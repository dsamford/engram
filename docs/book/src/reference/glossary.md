# Glossary

Short definitions of the terms this book uses, in alphabetical order. Each links to the page that explains it.

| term | meaning | more |
|---|---|---|
| **adjacency table** | An in-memory table of each node's neighbours, for one direction and one type or all types | [Derived structures](../architecture/derived-structures.md) |
| **anchor** | The node or relationship a pattern starts from | [The planner](../architecture/planner.md) |
| **audit trail** | The sealed, hash-chained record of logins, refusals and administration | [Configuration](configuration-audit.md#audit) |
| **autocommit** | A statement sent on its own, which is its own transaction | [Transactions](../using/transactions.md) |
| **beacon** | A keyed mark of how far a log or audit chain has got, which shows if the end was cut | [Limits: access, tenancy and audit](../known-limits-access.md#beacons) |
| **block cache** | The bounded memory through which paged segments are read | [Paged mode](../architecture/paged-mode.md) |
| **Bolt** | The network protocol between a driver and the server | [Bolt and PackStream](./bolt.md) |
| **bookmark** | A token a driver receives for a commit, and can send back to read from that point | [Result paging](../using/result-paging-bookmarks.md#bookmarks) |
| **bootstrap token** | A one-use credential for creating the first administrator | [Administration](../using/administration.md#the-first-administrator) |
| **bulk ingest** | A load mode that skips the log. A crash loses the load | [Loading data at scale](../using/bulk-loading.md) |
| **canary** | A deliberate fault that proves a test or gate can fail | [The gates](../development/gates.md) |
| **CAS** | Compare-and-swap: write only if the current value is the expected one | [Transactions](../using/transactions.md) |
| **catalogue** | The stored list of names, tokens, indexes, constraints and grants | [Key encoding](../architecture/key-encoding.md) |
| **change feed** | Committed changes, read with the `db.cdc.*` procedures | [Procedures](procedures-change-feed.md) |
| **checkpoint** | Moving the tail into segment files so the log behind them can be dropped | [Operations](../using/operations-maintenance.md#checkpointing) |
| **column encryption** | Encryption of one property under a key of its own | [Encryption](../using/encryption-columns.md#column-encryption) |
| **commit timestamp** | The number that orders a commit. All its writes share it | [Core concepts](../intro/core-concepts.md#commit-timestamps-and-versions) |
| **compaction** | Merging segments and dropping versions nobody can read | [The storage engine](../architecture/storage-engine.md) |
| **count fold** | Counting matches by multiplying weights, without creating rows | [The query path](../architecture/query-path.md) |
| **CSR** | Compressed sparse row: neighbours stored in one sorted array | [How Engram is different](../intro/how-its-different.md#how-the-graph-is-stored) |
| **custodian** | What holds the root key: the built-in keystore or OpenBao | [Encryption](../using/encryption-keys.md#encryption-keys) |
| **derived structure** | Anything computed from the rows and rebuildable from them, such as an index | [Derived structures](../architecture/derived-structures.md) |
| **dual control** | A rule that some statements need a second person's approval | [Administration](../using/administration-roles.md#the-built-in-roles) |
| **embedding** (a database) | Running the engine inside your own process | [Embedding Engram](../embedding/overview.md) |
| **embedding** (a vector) | A list of numbers that represents text or another object, for similarity search | [Schema](../using/schema-search-indexes.md#vector-indexes) |
| **epoch** | A counter that moves when something changes, so a cache can tell it is stale | [Derived structures](../architecture/derived-structures.md) |
| **fold** | Merging an index's recent changes into its base copy | [Indexes](../architecture/indexes-range.md#folding) |
| **gate** | A program that fails the build when a rule is broken | [The gates](../development/gates.md) |
| **group commit** | One disk sync shared by several commits | [Durability](../using/durability.md#group-commit) |
| **half-edge** | One of the two index rows of a relationship, one under each end | [How Engram is different](../intro/how-its-different.md#how-the-graph-is-stored) |
| **hash chain** | Log entries that each include the hash of the one before | [The commit log](../architecture/commit-log.md) |
| **HNSW** | The graph index used for approximate vector search | [Indexes](../architecture/indexes-vector.md#the-search-graph) |
| **key table** | The file of wrapped keys beside the keystore | [Encryption](../using/encryption-keys.md#encryption-keys) |
| **keystore** | The file that holds the root key, opened by unlock material | [Encryption](../using/encryption-keys.md#encryption-keys) |
| **KIND** | One byte in a key that says what sort of row it is | [Key encoding](../architecture/key-encoding.md) |
| **label** | A set a node belongs to | [Core concepts](../intro/core-concepts.md#labels) |
| **LDBC** | The council whose benchmark workloads the measurements are derived from | [Measurements](../measurements/index.md) |
| **ledger** | The file beside the key table that records its changes | [Encryption](../using/encryption-restore.md#restoring-the-key-table) |
| **legal hold** | A stop on deleting a realm's audit records | [Administration](../using/administration-legal-holds.md#legal-holds) |
| **lever** | A setting that switches one mechanism on or off, mostly for measurement | [Server CLI](./cli.md#measurement-levers) |
| **LSM** | Log-structured merge: write to memory, seal to immutable files, merge them | [The storage engine](../architecture/storage-engine.md) |
| **maintenance pass** | A background round that brings derived structures up to date | [Operations](../using/operations-maintenance.md#the-two-threads) |
| **membership** | The set of nodes that carry a label | [Derived structures](../architecture/derived-structures.md) |
| **morsel** | A small batch of rows one thread works on | [Concurrency](../architecture/concurrency-parallelism.md#parallelism-inside-a-statement) |
| **MVCC** | Multi-version concurrency control: writers add versions, so readers do not wait | [The storage engine](../architecture/storage-engine.md) |
| **namespace** | One graph within a realm | [Administration](../using/administration-tenants.md#declaring-a-namespace) |
| **OCC** | Optimistic concurrency control: run, then check at commit for conflicts | [Transactions](../using/transactions.md) |
| **OpenBao** | An external key manager that can hold the root key | [Encryption](../using/encryption-keys.md#encryption-keys) |
| **overlay** | Recent changes kept beside an index's base copy until a fold | [Indexes](../architecture/indexes.md) |
| **paged mode** | Serving from segment files through a cache, for graphs larger than memory | [Paged mode](../architecture/paged-mode.md) |
| **phantom** | A row that appears in a pattern's result because another transaction added it | [Transactions](../using/transactions-isolation.md#conditions-that-are-recorded) |
| **pin** | A named snapshot kept open for later reads | [Procedures](procedures-snapshots.md) |
| **precision locking** | Checking at commit whether new rows match what a transaction searched for | [Transactions](../using/transactions-isolation.md#conditions-that-are-recorded) |
| **principal** | The authenticated identity a session acts as | [Security posture](../using/security.md) |
| **profile** | A setting that decides which weak settings the server refuses | [Configuration](configuration-profiles.md#profile) |
| **projection** (of an algorithm) | The in-memory graph an algorithm runs on | [Graph algorithms](../architecture/graph-algorithms.md) |
| **property** | A named value on a node or relationship | [Core concepts](../intro/core-concepts.md#properties) |
| **purge** | Rewriting files so destroyed data leaves them | [Encryption](../using/encryption-deletion.md#what-completes-when) |
| **read committed** | Each read sees the newest committed value at that moment | [Transactions](../using/transactions.md) |
| **realm** | A tenant. The first part of every key | [Core concepts](../intro/core-concepts.md#realms-and-namespaces) |
| **reseal** | Rewriting an encrypted column under its newest key | [Encryption](../using/encryption-column-keys.md#column-keys) |
| **row budget** | The most rows a statement may hold before it is refused | [Result paging](../using/result-paging.md) |
| **seal** (a segment) | Turning the tail into an immutable segment | [The storage engine](../architecture/storage-engine.md) |
| **seal** (a value) | Encrypting it with a check that detects tampering | [Encryption](../using/encryption.md) |
| **seam** | A boundary built before the feature that will use it | [Seams](../architecture/seams.md) |
| **segment** | An immutable, sorted run of versions | [The storage engine](../architecture/storage-engine.md) |
| **SF** (as in SF10) | Scale factor: the size of a benchmark's data | [Measurements](../measurements/index.md) |
| **shared namespace** | A namespace tenants can be allowed to read | [Shared namespaces](../using/shared-namespaces.md) |
| **shred** | Destroying a key so the data sealed under it cannot be read | [Encryption](../using/encryption-deletion.md#deleting-a-tenant) |
| **sidecar** | A file that saves a derived structure so a restart can load it | [Indexes](../architecture/paged-mode-sidecars.md#writing-range-index-files) |
| **simulation** | Running the engine under a controlled clock and scheduler | [Deterministic simulation](../development/simulation.md) |
| **snapshot** | The timestamp a read sees the graph as of | [Core concepts](../intro/core-concepts.md#commit-timestamps-and-versions) |
| **spill** | Writing sealed segments to files in paged mode | [Paged mode](../architecture/paged-mode.md) |
| **step-up** | The strong login an administrative statement needs | [Administration](../using/administration.md#who-may-run-them) |
| **tail** | The newest versions, in memory and writable | [The storage engine](../architecture/storage-engine.md) |
| **TCK** | The openCypher conformance suite | [Cypher support](../using/cypher-support.md#conformance) |
| **tenant** | A customer or team whose data is kept apart. In the engine, a realm | [Security posture](../using/security.md) |
| **token** (of a name) | The 32-bit number a label, type or property name is stored as | [Core concepts](../intro/core-concepts.md#tokens) |
| **tombstone** | A version that records a deletion | [The storage engine](../architecture/storage-engine.md) |
| **type** | The single kind of a relationship | [Core concepts](../intro/core-concepts.md#relationships) |
| **unlock material** | What opens the keystore: a file, a passphrase or shares | [Configuration](configuration-keys.md#keys) |
| **WAL** | Write-ahead log: the file each commit reaches before it is acknowledged | [The commit log](../architecture/commit-log.md) |
| **warm** | Building derived structures at start-up, before connections are accepted | [Operations](../using/operations.md#starting) |
| **weakened default** | A setting less strict than the default, reported at every start | [Configuration](./configuration.md#weakened-defaults) |
| **witness** | A file in the data directory that shows whether a key table was rolled back | [Encryption](../using/encryption-restore.md#restoring-the-key-table) |
| **worker** | A server thread that runs statements | [Concurrency](../architecture/concurrency-threads.md#threads) |
