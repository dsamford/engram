# Operators and functions

Every operator and every function the evaluator has. A name that is not here is
refused with `Neo.ClientError.Statement.SyntaxError`. `SHOW FUNCTIONS` lists them too.
Function names ignore case.

Unless a row says otherwise, **a function given null returns null**, and one
given a value of the wrong type is refused with
`Neo.ClientError.Statement.TypeError`. A value of the right type that will not do, such as `left('a', -1)`, is an
`ArgumentError`.

## Operators

From loosest to tightest:

| operators | meaning |
|---|---|
| `OR` | |
| `XOR` | |
| `AND` | |
| `NOT` | |
| `=` `<>` `<` `<=` `>` `>=` | comparison. `a < b <= c` means `a < b AND b <= c` |
| `IN`, `STARTS WITH`, `ENDS WITH`, `CONTAINS`, `=~`, `IS NULL`, `IS NOT NULL`, `IS :: T`, `IS TYPED T`, `IS NOT :: T`, `:: T` | membership, text, null and type tests |
| `+` `-` `\|\|` | |
| `*` `/` `%` | |
| `^` | power. Always gives a Float. Groups from the left |
| unary `-` `+` | |
| `x.key`, `x[i]`, `x[a..b]`, `x:Label`, `x {…}` | access, label test, map projection |

**In a map projection, write a node or relationship as `b: b`:** `a {.name, b: b}`. With the bare name, `a {.name, b}`, the statement
can be refused, or the node can come back without its properties. A bare name that holds a plain value works.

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
- `||` joins two strings or two lists, and converts nothing: `'a' || 1` is refused,
  where `'a' + 1` is `'a1'`. Null on either side gives null.
- `!=` does not exist. Write `<>`.

## CASE

```cypher
MATCH (p:Person)
WITH p, CASE WHEN p.born < 1800 THEN 'earlier' ELSE 'later' END AS era
RETURN p.name AS name, era, CASE p.name WHEN 'Ada' THEN 1 ELSE 0 END AS isAda
ORDER BY name
```

After `CASE x`, a `WHEN` takes a value, a comparison, or several of them between
commas. An arm is chosen when one of its tests is true:

```cypher
UNWIND [-1, 0, 7, null] AS x
RETURN x, CASE x WHEN IS NULL THEN 'none' WHEN 0, < 0 THEN 'low' ELSE 'high' END AS level
```

```text
x      level
-1     low
0      low
7      high
null   none
```

The tests are `=`, `<>`, `<`, `<=`, `>`, `>=`, `STARTS WITH`, `ENDS WITH`, `=~`,
`IS NULL`, `IS TYPED T`, and the last two with `NOT`.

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
| `sum(x)` | 0 | numbers, or durations. Overflow of an integer or a duration is refused |
| `avg(x)` | null | numbers, giving a Float, or durations |
| `min(x)`, `max(x)` | null | any type. See [ordering](./cypher-support-types.md#order) |
| `collect(x)` | `[]` | a list, without nulls |
| `stDev(x)`, `stDevP(x)` | 0.0 | sample and population. 0.0 for fewer than two values |
| `percentileCont(x, p)` | null | interpolated. `p` is from 0 to 1 |
| `percentileDisc(x, p)` | null | a value from the data |

All skip nulls. All take `DISTINCT`: `count(DISTINCT p.city)`. `sum` and `avg`
refuse numbers and durations mixed.

```cypher
UNWIND [duration('P1M'), duration('P40D'), duration('PT25H')] AS d RETURN sum(d) AS total
```

```text
total
P1M40DT25H
```

These names mean the same: `collect_list` for `collect`, `percentile_cont` and
`percentile_disc`, `stdev_samp` for `stDev` and `stdev_pop` for `stDevP`.

## Numbers

| function | gives |
|---|---|
| `abs(x)` | the magnitude, in the same type |
| `sign(x)` | -1, 0 or 1 |
| `ceil(x)`, `floor(x)` | a Float. `ceiling` is another name for `ceil` |
| `round(x[, places[, mode]])` | a Float. [Rounding](#rounding) says where a number half way goes |
| `sqrt(x)`, `exp(x)`, `log(x)`, `log10(x)` | a Float. `log` is the natural logarithm, and `ln` is another name for it |
| `sin`, `cos`, `tan`, `cot`, `asin`, `acos`, `atan`, `atan2(y, x)` | a Float, in radians |
| `sinh(x)`, `cosh(x)`, `tanh(x)`, `coth(x)` | a Float, the hyperbolic functions |
| `degrees(x)`, `radians(x)`, `haversin(x)` | a Float |
| `isNaN(x)` | true if the number is NaN |
| `pi()`, `e()` | constants |
| `rand()` | a pseudo-random Float from 0 up to 1. Its sequence repeats after a restart, so never use it for secrets. It is drawn anew for each row that asks, so `WHERE rand() < 0.5` keeps about half |

### Rounding

| call | a number half way between two goes | example |
|---|---|---|
| `round(x)`, `round(x, 0)` | up | `round(-1.5)` is `-1.0` |
| `round(x, places)` | away from zero | `round(-1.55, 1)` is `-1.6` |
| `round(x, places, mode)` | as the mode says | `round(1.25, 1, 'HALF_EVEN')` is `1.2` |

The modes are `UP`, `DOWN`, `CEILING`, `FLOOR`, `HALF_UP`, `HALF_DOWN` and
`HALF_EVEN`. `UP` and `DOWN` mean away from zero and toward it. Rounding goes by the
decimal digits you see, so `1.55` counts as half way at one place. A negative
number of places is refused.

## Strings

Positions and lengths count Unicode code points, not bytes. An emoji made of several code points, such as a flag, counts as
several.

| function | gives |
|---|---|
| `toUpper(s)`, `toLower(s)` | changed case. Also `upper` and `lower` |
| `trim(s)`, `lTrim(s)`, `rTrim(s)` | without white space at both ends, the start, the end |
| `bTrim(s[, chars])`, `lTrim(s, chars)`, `rTrim(s, chars)` | without any of the characters in `chars`: `bTrim('xxyhixy', 'xy')` is `'hi'` |
| `trim(BOTH 'x' FROM s)` | without that one character. `LEADING` and `TRAILING` trim one end |
| `left(s, n)`, `right(s, n)` | the first or last `n` characters |
| `substring(s, start[, length])` | from `start`, counted from 0 |
| `replace(s, from, to)` | every occurrence replaced |
| `split(s, separator)` | a list. The separator is a string or a list of strings. An empty one splits every character: `split('abc', '')` is `['a', 'b', 'c']` |
| `reverse(s)`, `size(s)`, `isEmpty(s)` | backwards, the length, whether it is empty |
| `char_length(s)`, `character_length(s)` | the length of a string. They refuse a list |
| `normalize(s[, form])` | the text in a Unicode normal form: `NFC` (the default), `NFD`, `NFKC` or `NFKD`. By Unicode 17.0. `s IS NORMALIZED` and `s IS NFD NORMALIZED` test it |

`size` takes a string or a list. It refuses a map.

## Conversion and type

| function | gives |
|---|---|
| `toInteger(x)` | from a number, string or boolean. A Float is cut toward zero. `'2.9'` gives `2`. Text that is no number gives null |
| `toFloat(x)` | from a number or a string. Text that is no number gives null |
| `toBoolean(x)` | from a boolean, the text `true` or `false`, or an integer: 0 is false and any other true. Other text gives null |
| `toString(x)` | from a scalar, a temporal value, a vector, a matrix or a sparse vector |
| `toIntegerOrNull(x)`, `toFloatOrNull(x)`, `toBooleanOrNull(x)`, `toStringOrNull(x)` | null for a value that cannot be converted. `toIntegerOrNull` is stricter than `toInteger`: it gives null for `'2.9'` and for a boolean |
| `toIntegerList(x)`, `toFloatList(x)` | from a list or a vector. An element that does not convert becomes null |
| `toStringList(x)`, `toBooleanList(x)` | the same, from a list |
| `valueType(x)` | the type's name, such as `INTEGER NOT NULL` |
| `coalesce(a, b, …)` | the first that is not null |
| `nullIf(a, b)` | null if `a = b`, and `a` otherwise. `nullIf(1, 1.0)` is null |

`x IS :: INTEGER`, or `x IS TYPED INTEGER`, tests a type. See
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
| `nodes(p)`, `relationships(p)` | the parts of a path, in order. They refuse a list |
| `length(p)` | the number of relationships in a path. Also `path_length`. For the list `r` of `-[r*]->`, write `size(r)` |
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
| `randomUUID()` | a new version 4 UUID for each row that asks, from the operating system's random source |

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

## APOC

Engram has 45 of APOC's functions built in, with nothing to install:

| group | functions |
|---|---|
| lists: `apoc.coll.` | `avg`, `contains`, `flatten`, `frequencies`, `indexOf`, `intersection`, `max`, `min`, `pairs`, `sort`, `subtract`, `sum`, `toSet`, `union`, `zip` |
| maps: `apoc.map.` | `fromLists`, `fromPairs`, `groupBy`, `merge`, `mergeList`, `removeKey`, `removeKeys`, `setKey`, `submap`, `values` |
| text: `apoc.text.` | `capitalize`, `clean`, `join`, `regexGroups`, `replace`, `split` |
| numbers and dates | `apoc.number.format`, `apoc.date.format`, `apoc.date.parse`, `apoc.date.currentTimestamp` |
| the graph | `apoc.node.degree`, `apoc.node.degree.in`, `apoc.node.degree.out`, `apoc.any.properties`, `apoc.label.exists` |
| JSON | `apoc.convert.toJson`, `apoc.convert.fromJsonMap`, `apoc.convert.fromJsonList` |
| other | `apoc.create.uuid`, `apoc.util.sha256` |

```cypher
RETURN apoc.coll.toSet([1, 2, 2]) AS set, apoc.text.join(['a', 'b'], '-') AS text
```

```text
set       text
[1, 2]    a-b
```

`SHOW FUNCTIONS YIELD name, signature WHERE name STARTS WITH 'apoc.'` gives the arguments of each. Five
[procedures that write](../reference/procedures.md#apoc-procedures) are there too.

Any other APOC name is refused, and for the common ones the message says what to use:
`apoc.periodic.iterate` names `CALL { … } IN TRANSACTIONS`.

Some answers differ from APOC's:

- **Lists.** A set keeps the first of equal values, in the order they came. `apoc.coll.sort` refuses nulls and mixed types.
- **Maps.** A node where a map belongs is refused. Use `properties(n)`.
- **Dates.** `apoc.date.format` and `parse` take no week letters (`Y`, `w`, `W`, `F`), and refuse an unknown time zone.
- **Numbers.** `apoc.number.format` knows fourteen languages (da, de, en, es, he, id, it, ja, ko, nl, pt, th, tr, zh), and no
  exponent or currency sign.
- **The graph.** `apoc.node.degree(null)` is 0, and `apoc.label.exists` of null is null. Write out the types that `degree`
  counts.
- **Encryption.** `apoc.any.properties(n, ['name'])` counts as computed from every encrypted property of `n`, so a comparison
  with its result can be refused. `n {.name}` counts only the properties it lists.
- `apoc.util.sha256` refuses nodes, points and vectors.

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
| APOC | [`crates/engram-cypher/src/apoc.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/apoc.rs), and the catalogue `SHOW FUNCTIONS` lists: [`functions.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/functions.rs) |
| Aggregates | [`crates/engram-graph/src/interp.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/interp.rs): `fold_aggregate_values`, `percentile_value` |
| Precedence | [`crates/engram-cypher/src/parser.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/parser.rs): `or_expr` to `postfix` |
| Tests | [`crates/engram-cypher/tests/expressions.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/tests/expressions.rs), [`crates/engram-cypher/tests/a_float_where_an_integer_is_wanted_is_taken_as_neo4j_takes_it.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/tests/a_float_where_an_integer_is_wanted_is_taken_as_neo4j_takes_it.rs), [`crates/engram-cypher/tests/the_bits_functions_work_on_integer_words.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/tests/the_bits_functions_work_on_integer_words.rs) |
