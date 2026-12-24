# The statement cache

Engram caches parsed statements by their text. Parsing depends only on the text, so an entry is never out of date. No
plan is cached. Read this page to size the cache, or to understand how tenants share it without seeing each other.

## In short

- Send values as parameters. `{name: $name}` is one cached statement. `{name: 'Ann'}` is a new one for each name.
- `--statement-cache` sets how many statements one tenant namespace may hold in a cache: 1,024 by default. `0` turns
  the cache off.
- All caches together stay within one memory budget: a 64th of the memory the process may use, at least 32 MiB and at
  most 4 GiB.

## How it is divided

Each engine worker has a cache. Each cache is divided into *partitions*, one for each realm and namespace. A statement
is looked up only in its own partition.

A shared partition would leak. Statement text contains values, and a hit is faster than a miss, so a client could learn
that another tenant had run exactly some text.

The budget is divided equally among the tenants the server serves, plus one share for the server's own realm:

| Memory ceiling | Budget | 10 tenants | 1,000 tenants | 10,000 tenants |
|---|---|---|---|---|
| 8 GiB | 128 MiB | 12 MB | 134 KB | 13 KB |
| 64 GiB | 1 GiB | 98 MB | 1 MB | 107 KB |
| 160 GiB | 2.5 GiB | 244 MB | 2.7 MB | 268 KB |

A share does not depend on who has used the cache. So a tenant's first statement changes nothing for the others, and
no tenant can learn from the cache that another has started work. Shares change only when the number of tenants does.
A tenant that then holds more than its share gives up its least recently used partitions.

A server with no security configuration serves one tenant. It divides among the realms that use the cache, so there a
realm's first statement does shrink the other shares.

## What a statement costs

A statement is charged for its text and for everything that parsing built, counted when it is cached. That is 2 to
27 KB for the statements that applications and the LDBC Interactive reads send. Text dense with items costs more:
`RETURN [0],[0],…` holds over a hundred bytes for each byte of its own.

A statement that costs more than its tenant's whole share is parsed and not cached. A partition also holds at most
8 MiB of statements.

## When a share is full

- The tenant gives up its own least recently used statement. It never pushes out another tenant's.
- Only about one in four new statements is then cached. A tenant whose statements never repeat does not pay to store
  and drop each one.
- A tenant that uses many namespaces loses its own least recently used partition.

## Large shares and small shares

| A tenant's share gives each worker | Its statements are held | Cost |
|---|---|---|
| At least 1 MiB (`SPREAD_ROOM`) | In every worker's own cache | A copy per worker. Lookups wait on no other worker. |
| Less | In as many caches as the share gives 1 MiB each, at least one | One copy. The workers that serve the tenant share that cache's lock. |

With 8 workers and an 8 GiB ceiling, the change comes past 15 tenants. Which cache holds a tenant is fixed by its realm
and the number of workers.

One cache holds up to 4,096 partitions, or one for each tenant past that. A tenant held in fewer caches may have more
partitions in each, so it holds as many in all.

When a tenant's share is full in every worker's cache, a worker that caches one more gives up one of its own, once it
holds half its fair part. Below that, workers that hold more are asked to give some up at their next statement. No
worker waits for another's lock to do this. A worker that the tenant's sessions have left gives its statements up when
the tenant needs the room.

## When entries go

| Event | What is dropped |
|---|---|
| `DROP NAMESPACE` | That namespace's partition, in every cache |
| The destruction of a realm's keys | Every partition of the realm |

The text and the literals in it go too. A statement that was being parsed at that moment is not cached afterwards.

## In the source

| What | Where |
|---|---|
| The cache | [`crates/engram-cypher/src/cache.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/cache.rs): `StatementCache`, `SPREAD_ROOM`, `ENTRY_BYTES` |
| What a parsed statement holds | [`crates/engram-cypher/src/cache/held.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/cache/held.rs) |
| The budget | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `derive_statement_cache_bytes`, `worker_statement_caches` |
| Its use in a session | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs): `set_statement_cache` |
| The counters | [`crates/engram-bolt/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/lib.rs): `STATEMENT_CACHE_HITS`, `STATEMENT_CACHE_MISSES` |

## Next

- [The planner](./planner.md)
- [Tuning guide](../reference/tuning.md)
