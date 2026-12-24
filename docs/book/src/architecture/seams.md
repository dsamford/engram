# Seams not yet on the serving path

Three crates are built, tested and simulated, and **no server or library calls them**. This page says what they are, so
that nobody takes their presence for a feature.

| Crate | What it is | What Engram does not have |
|---|---|---|
| `engram-objstore` | An interface to object storage | Storing segments in S3 or a similar service |
| `engram-blob` | Large media stored by reference | Handling of large files |
| `engram-exec` | Operators on bitmaps of rows | Bitmap operators in query execution |

`engram-graph`, `engram-server`, `engram-bolt` and `engram` contain no use of them. Only the simulation, the fuzz targets
and their own tests do.

```mermaid
flowchart LR
    SIM["engram-sim"] --> O["engram-objstore"]
    SIM --> B["engram-blob"]
    SIM --> X["engram-exec"]
    O --> C["engram-crypto"]
    B --> C
    B --> S["engram-store"]
    X --> S
    SRV["engram-server"] -. "no edge" .-> O
```

## Why build them first

Some decisions cannot be added later:

- An error type at a network boundary must exist before the first adapter, or that adapter's errors become the interface.
- A list of stored files by content cannot be rebuilt for files that were already referenced some other way.
- Data that was once readable without a key cannot be made unreadable by destroying a key.

Encryption at rest was built for the same reasons, and it *is* on the serving path. It has its own page:
[The key ring and the keystore](./seams-key-ring.md).

## `engram-objstore`

A trait, `ObjectTier`, with an in-memory implementation and one that injects faults. A real adapter for a network service
would live in a crate of its own, because such clients start their own threads and cannot be simulated. No engine crate
may depend on `reqwest` or `tonic`, and the `c-deps` gate checks it.

**The errors are the point.** Common client libraries give one general error for a refused connection, a timeout and a
server failure. Here a status is classified, and anything unknown becomes `Unavailable`, never `NotFound`. The dangerous
mistake is to read a network failure as "the object does not exist", because a caller might then delete its reference.
`Indeterminate` is an answer of its own, for a service that says it does not know.

| Status | Becomes |
|---|---|
| 404, 410 | `NotFound` |
| 429, 503 | `Throttled` |
| Anything else | `Unavailable` |

**Placement is checked at construction.** `TierPolicy::new` refuses to put vectors on a tier that cannot serve them.

**An object is named by the hash of its sealed bytes.** The name says which bytes, and not what they are. So each object
is also sealed together with what it is: a segment with its sequence number, a part of a file with the file's key and
its position. A reader says what it expects. If the reference names another object, the hash matches and the object still
refuses to open.

## `engram-blob`

The graph would hold a small `BlobRef`. The bytes would live in a store addressed by content. Between them is a
*manifest entry*, a row in Engram's own store that counts references and records where the bytes are.

| Relationship | How it is kept |
|---|---|
| Node to manifest entry | Enforced, in a transaction, with no call to the object store |
| Manifest entry to bytes | Checked, never enforced. A failure of the object store must not fail a write to the graph. |

A check that was never made is `NotAttempted`. It never reads as `Intact`.

| Size | Placement |
|---|---|
| Up to 4 KiB | In the record |
| Up to 1 MiB | In Engram's store, under a key of its own |
| Larger | In the external store |

**Each file has a random key**, wrapped by the tenant's. A key derived from the content could be derived again by anyone
who has the content, so destroying it would mean nothing. Files with the same content are found through the manifest.

**Files are sealed in parts.** A read of a range opens only the parts it needs. Each part is bound to its file, its position
and the number of parts, so a part that was moved, or a file that was cut short, does not open.

## `engram-exec`

`RowIdSet` is a set of rows as a bitmap. `RowDirectory` maps ids to positions in it. `semi_mask` keeps the rows of one set
that are in another.

`semi_mask` also reports how many rows went in and how many came out. Restricting rows to a tenant, to the candidates of
a vector search or to a filter are all the same operation, so one operator would measure each one's effect as it runs.
The restricting side arrives through a trait, `CandidateSource`, that an index or a filter could implement.

## In the source

| What | Where |
|---|---|
| The object-storage interface and errors | [`crates/engram-objstore/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-objstore/src/lib.rs): `ObjectTier`, `TierError`, `classify_status` |
| Sealing and placement | [`crates/engram-objstore/src/seal.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-objstore/src/seal.rs): `TierPolicy`, `store_sealed`, `fetch_sealed` |
| Finding the newest root after a loss | [`crates/engram-objstore/src/beacon.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-objstore/src/beacon.rs): `RootBeacon` |
| Injected faults | [`crates/engram-objstore/src/fault.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-objstore/src/fault.rs): `FaultTier` |
| References and placement by size | [`crates/engram-blob/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-blob/src/lib.rs): `BlobRef`, `place`, `T0_MAX`, `T1_MAX` |
| The manifest | [`crates/engram-blob/src/manifest.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-blob/src/manifest.rs): `ManifestEntry`, `VerifyState` |
| Parts of a file | [`crates/engram-blob/src/chunks.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-blob/src/chunks.rs): `seal_chunked`, `open_range` |
| Removing unused files | [`crates/engram-blob/src/gc.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-blob/src/gc.rs): `plan_sweep`, `Liveness` |
| Row sets | [`crates/engram-exec/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-exec/src/lib.rs): `RowIdSet`, `semi_mask`, `CandidateSource` |

## Next

- [The key ring and the keystore](./seams-key-ring.md)
- [Roadmap](../roadmap.md)
