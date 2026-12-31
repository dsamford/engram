# Isolation in detail

Exactly what a commit checks, and what can still go wrong. Read
[Transactions and isolation](./transactions.md) first. Read this page when your
application depends on a condition such as "no such node exists" or "the total is
under a limit".

## What can still go wrong

The commit check catches changes to rows you **read**. It catches rows that appear
later only for some conditions. These are the cases it misses. In each one, two
transactions check, both write something the other's check would have found, and
**both commit**:

| the check | why it is missed |
|---|---|
| `MATCH (b:Booking) WHERE b.day = 3 RETURN b` in a statement that only reads and finds some, then a write that rests on **how many** there are | bookings added meanwhile are not noticed. Use a map, or count and write in one statement |
| `UNWIND $rows AS r MATCH (b:Booking {day: r.day}) RETURN b` in a statement that only reads, then a write | a map whose value comes from a row is recorded only by a statement that writes. So another session can create that key meanwhile. A plain index on `day` does not change this, and neither does writing it as `WHERE b.day = r.day`. With a uniqueness constraint on `day`, the map is checked |
| `WHERE b.day = 3 OR b.room = 7`, in any statement | an `OR` is recorded only if every branch fixes the same property, unless another equality stands beside it with `AND`. In a statement that only reads, it also needs a range index on that property. For several values of one property write a list, `b.day IN [3, 4]`, which is recorded where it finds none |
| `MATCH (b:Booking) WHERE b.start > 9 …`, in any statement. The same for `STARTS WITH`, `CONTAINS`, `IS NULL` and `<>` | a range or other comparison **alone** is not recorded. Only `=` and a list of values are |
| `WHERE NOT EXISTS { (:Lock) }` | a label with no property values is not recorded there |
| `EXISTS { MATCH (d:Depot {n: 9}) WHERE d.open = true }`, and the same in `COUNT { }` or a pattern comprehension | a map beside a `WHERE` inside such a body is not recorded |
| `MATCH (x)-[:STOWED_IN]->(:Depot {n: 9})`, while no such depot exists and other `STOWED_IN` relationships do | the search starts from the depot, finds none and records nothing |

What to do, best first:

1. **Declare a uniqueness constraint** on what must not appear twice. However each
   session looked first, only one of them can commit the value. Two exceptions: on
   relationships it has [gaps](./schema-constraints.md#on-relationships), and under
   [`--bulk-ingest`](./bulk-loading-bulk-ingest.md#what-changes) it does not protect
   writes that overlap.
2. **Write the condition in a form that is [recorded](#conditions-that-are-recorded)**,
   with a literal or a parameter. If your write rests on there being none, any of these
   forms is recorded. If it rests on how many there are, write the condition as a map with
   no `WHERE` beside it, `MATCH (b:Booking {day: $day})`, or look and write in one
   statement.
3. **`MERGE` the thing** instead of checking and creating.
4. **Make both transactions write one common node**, such as a counter for the day.
   Two writes to one node always conflict.

Isolation level names, for comparison:

| anomaly | in a transaction that writes |
|---|---|
| reading uncommitted data | cannot happen |
| lost update | refused |
| write skew on rows you read | refused |
| a row you read changes before you commit | refused |
| a new row matches your condition (a phantom) | refused for the forms [below](#conditions-that-are-recorded). Possible for the rest |

A transaction that only reads sees one snapshot, so none of these can happen in it.

## What the commit checks

A transaction that wrote is checked against every commit made since it began. It is
refused if one of those commits:

1. **wrote a row it wrote**;
2. **changed a node or relationship it read**;
3. **added or removed something in a range it walked**, such as a node's
   relationships of a type, or a label's members when it counted them;
4. **made a node that matches a condition it recorded**, or changed one so that it
   matches.

A transaction that wrote nothing is not checked.

### How precisely a read is recorded

How much of a node a read holds depends on the statement:

| the read | refused by a change to |
|---|---|
| in a statement that also writes, a node its `MATCH` starts from | the properties and labels the statement uses |
| either end of a relationship that `CREATE` or `MERGE` adds between two matched nodes | the properties the statement uses, the pattern's label, or a delete of the node |
| any other read: a node that `MERGE` finds, a node reached by a hop, or a statement that only reads | anything on the node |

A statement uses the whole node if it returns, passes on or inspects it as a whole:
`n`, `properties(n)`, `keys(n)`, `n[$k]`, `n {.*}`, `SET n = map`, `labels(n)` or
`n:Label`, or if it names a property that nothing has ever stored.

So this statement does not conflict with a session that updates `a.lastSeen`:

```cypher
MATCH (a:Account {id: 'a-1'})
CREATE (:Audit {account: a.id})
```

The same work in two statements of one transaction does conflict, because the first
only reads.

A `MERGE` that finds its node conflicts with any change to that node, even to a
property it does not name. The retry gets through when the transaction is short.

### Relationships

- **A hop** records the relationships it walked from each node: of the hop's types,
  in its direction, and narrowed by the far end's labels and map where the hop has
  them. A new relationship that the hop would have followed refuses the commit. This
  also holds for `WHERE NOT (a)-[:T]->(:B)`, `EXISTS`, `COUNT` and pattern
  comprehensions.
- **Writers under one hub do not refuse each other** when they ask for different
  ends.
- **A walk that starts from a type** and not from a node records the whole type. So
  does a hop that ruled nodes out because they lack a rare type, and a hop over
  types that have no relationships at all. Any new relationship of that type then
  refuses the commit. On a common type that causes many retries. Give the start a
  label or a value to narrow it.
- **A hop whose far end is found by a key**, where the near end is already bound and has more relationships than the
  key finds nodes, records the key's values and the range between the two nodes, whether or not a relationship is there.
  Past 10,000 such pairs, a transaction records the bound node's range instead. `--no-bound-end-seek` turns this off.
- **A hop over any type**, and the inner steps of a variable-length hop, are recorded
  without narrowing by the end.
- A transaction opened for reading records nothing.

### Deletes

A delete refuses the commit if the row was there when the statement that read the
range ended, or was made after the transaction began. A row both made and deleted
after that point changes nothing. If the store no longer holds the history needed to
tell, the commit is refused.

Telling these apart costs one read for each deleted row, while every writer waits.
So one commit spends at most a millisecond on it, or 1,553 reads, and past either
limit it is refused. A large `DETACH DELETE` beside your transaction can refuse it
this way. The refusals are counted in
`engram_store_range_reads_refused_past_the_latch_budget_total` and
`engram_store_range_reads_refused_past_the_point_read_cap_total`. A program that
opens a store through `engram_store` itself gives the store its clock
(`Store::set_latch_clock`). Without one, only the count applies.

`engram_store_reads_admitted_by_precision_total` counts reads that passed and that a
check of whole nodes would have refused.

## Conditions that are recorded

Checking conditions against new rows is called **precision locking**. It is on by
default. These forms are recorded:

| form | recorded as |
|---|---|
| `MATCH (n:P {id: 1})`, `MATCH (n:P {id: $id})` | the label and the values |
| `MATCH (n:P)` or `MATCH (n)` with no map and no `WHERE`, returned, counted or added up | the label, or every node. Any new one refuses the commit |
| in a statement that **writes**: `UNWIND $rows AS r MATCH (n:P {id: r.id})` | one condition for each row |
| `OPTIONAL MATCH (d:Depot {n: 9})` with no `WHERE` | the label and the values |
| the start of an `EXISTS { }`, `COUNT { }` or pattern comprehension that is not bound outside, with a map, and with no `WHERE` of its own | the label and the values |
| the far end of such a path, or of a `WHERE` pattern, when an index on that end is used to start from it | the end's label and values. A new node that matches refuses the commit even if nothing connects to it |
| `MERGE (n:P {id: 1})` | the label and the values, for each row |
| in a statement that **writes**: an equality or `IN` list on the start in `WHERE`, or `OR`s in which every branch fixes the same property | one condition for each value. More values than fit hold the whole label |
| in a statement that **writes**: a map with a `WHERE` beside it, in `MATCH` or `OPTIONAL MATCH` | the map's values and the equalities and lists of the `WHERE`, whatever it found |
| in a statement that **only reads**: an equality or `IN` list in `WHERE`, or a map with a `WHERE` beside it, that found nothing | recorded. A new node that matches refuses the commit |
| in a statement that **only reads**: `OR`s in which every branch fixes the same property, when a range index on it answers the lookup | one condition for each value, if they fit. Otherwise nothing |

A change to an existing node counts too, if the node comes to match. A changed node
refuses the commit only if the change touches what the statement used, the labels, or
a property the condition tests.

A condition on a **name nothing has used yet** is recorded by its name. Two
transactions that `MERGE` the first `Invoice` ever leave one node. In a database
that is encrypted at rest and has never stored a name, any first name that another
session creates refuses such a commit, and the retry succeeds.

A node that an earlier clause already bound is not recorded as a condition, because
it is a read of one node. A start with no label and no map is not recorded if its
path holds a bound node: only a new relationship could add a row, and the bound
node's range catches that.

## MERGE

| pattern | two sessions at once |
|---|---|
| `MERGE (n:P {id: 1})` | leave one node, by precision locking or by a uniqueness constraint |
| `MATCH (a), (c) MERGE (a)-[:T]->(c)` | leave one relationship, with precision locking on or off. Other relationships of the two nodes do not conflict |
| `MATCH (a) MERGE (a)-[:T]->(:N {k: 1})` | leave one relationship and one end. Merging different ends under one hub does not conflict |

In the last form, a map on the relationship is not part of the check. Another
session's relationship of that type to a matching end refuses the commit even if its
map differs. The retry then creates its own.

## Large transactions, and large loads beside them

**A transaction holds up to 10,000 conditions one by one**, over all its statements, and
many more [in a compact form](../reference/constants.md#storage). The compact form can refuse a commit without
need, and never misses one. So a `MERGE` of 50,000 new keys is refused if another
session created one of them meanwhile, and not for some other key of the label. Past
both numbers it holds the whole label: any new node of the label then refuses it.

Numbers, strings, booleans, dates, times and durations have a compact form, and so do
lists of them. A map, a vector, NaN, and a list that holds a null do not. Past the first
10,000, a condition on such a value alone holds the whole label.

**Beside a large load**, a commit tests its conditions in a few rounds, each over
what was committed since the last. If the last round still leaves more than 4,096 new node
records to test, the commit is refused with an error that drivers retry.

## A transaction older than the commit window

The store remembers the last 65,536 keys committed, across all tenants. This is the
**commit window**. A transaction that began before it is checked too. **What it recorded is
checked, or the commit is refused.** Its commit finds what changed in the store itself,
which takes longer:

- To test its conditions, it reads the node records of its namespace that are in memory, or
  in a file that holds anything written since it began. After a full compaction that is all
  of them.
- One such commit reads at a time for each database. Together they take at most a quarter of
  the server's workers, and at least one. The others wait their turn. If half the workers
  already wait, the commit is refused with an error that drivers retry.
- A `COMMIT` that reads or waits this way ends at its timeout, or when its client goes
  away. Nothing is then published.
- If too much is still left to compare, the commit is refused with an error that drivers
  retry.

So keep transactions short for speed. For a key that must stay unique, declare a
uniqueness constraint. On relationships it has [gaps](./schema-constraints.md#on-relationships).

Two counters show what old ones cost:

- `engram_store_commits_that_walked_total`: the commits that read the store this way
- `engram_store_records_walked_by_commits_total`: the records they read

See [Counters](../reference/observability.md).

## What it costs

Precision locking refuses some commits that read checks alone would let through, and
the retry absorbs them. Against read checks alone it measured within 1% on the SF3
read families, 4–8% slower on the write profiles at one client, and 10% slower at 32
clients writing one hot node, with every conflict absorbed by the retry.

`--no-precision-locking` turns it off. Conditions are then never recorded. A
uniqueness constraint, and `MERGE` of a relationship between two bound nodes, still
hold.

`Graph::commit_txn` and `Graph::commit_owned` check alike. A program that builds a
`Graph` itself, rather than opening a database through the server or the `engram`
library, gets precision locking only after `Graph::set_precision_locking(true)`.

## A statement on its own

**One that can write** runs as a transaction and is checked as above. The server
decides from the statement's text whether it can write.

**One that cannot write** has no transaction. It reads committed data row by row. A
commit that lands while it runs can be seen by later rows and not by earlier ones, or
in the rows and not yet in a count. Running on several threads does not change which
anomalies are possible. If you need one consistent view, put the statement in an
explicit transaction.

One change is refused rather than misread. If an encrypted property's key is rotated
while a statement runs, or a property becomes encrypted, the statement fails with
`Neo.TransientError.Transaction.Outdated` and publishes nothing. See
[Encryption](./encryption.md).

## Why single reads are not snapshots

Work such as claiming a job depends on a compare-and-swap: lock the row, read the
**current** value, compare, write. If that read returned an old snapshot, every
contender would pass its check, and all but one of the updates would be lost without
an error. So reads outside a snapshot always return the newest committed value.

In the storage engine this is `Store::cas`. It releases its lock on every path, and
on a mismatch it returns the value that was there.

Two kinds of lost update need two mechanisms:

| kind | example | what stops it |
|---|---|---|
| inside a record | two sessions set different properties of one node, and each writes the whole record back | a latch on each entity |
| across a statement | two sessions read `hits` as 5 and both write 6 | the commit check, and the server's retry |

## In the source

| what | where |
|---|---|
| Conditions and how they are tested | [`crates/engram-graph/src/precision.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/precision.rs): `Restriction`, `PredicateGuard`, `PendingNames` |
| Limits | [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs): `PRECISION_MAX_DELTA`, `COMMIT_WINDOW_CAP`, `RANGE_DELETE_POINT_READS_CAP`, `LatchClock`; [`crates/engram-graph/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/lib.rs): `RESTRICTIONS_PER_TXN_MAX` |
| The default | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `ServerConfig::precision_locking` |
| Tests | [`crates/engram-graph/tests/precision_locking.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/precision_locking.rs), [`crates/engram-graph/tests/a_relationship_made_under_a_transactions_hop_refuses_its_commit.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_relationship_made_under_a_transactions_hop_refuses_its_commit.rs), [`crates/engram-graph/tests/every_start_site_that_registers_nothing_by_its_map_is_listed.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/every_start_site_that_registers_nothing_by_its_map_is_listed.rs), [`crates/engram-graph/tests/a_long_write_commits_beside_writers_that_change_nothing_it_read.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_long_write_commits_beside_writers_that_change_nothing_it_read.rs) |
