# What encryption guarantees

This page states what encryption at rest protects, what it leaves visible, and what
it costs. Read it when you assess a threat: a stolen disk, a leaked backup, someone
who can write the data files. For what to configure, start at
[Encryption](./encryption.md).

Every value is sealed with AES-256-GCM under a key of its own namespace at the
moment it reaches disk, and opened when it comes back. A copy of the data
directory, a backup of it or a replica's files holds ciphertext. Whoever has one can
check the log's hash chain, which needs no key, and cannot read a value.

## What is encrypted

| on disk | what is sealed |
|---|---|
| the write-ahead log | every value, before it is appended |
| segment files | every value, as a spill, a conversion to paged storage or a compaction writes it |
| range-index sidecars | the whole file, since an index is its property's values in sorted order |
| vector-index sidecars | every record, under its graph's namespace key. A store that seals refuses a record in the clear |
| the warm set (`warmset.tsv`, `warmset-carried.tsv`) | the whole of both files. They hold the default graph's label and property names, with sizes and counts of starts |
| schema names | labels, relationship types, property names, index and constraint names, for every graph created with encryption on |
| the audit trail | its records, under an audit key of its own (see [the configuration file](../reference/configuration-audit.md#audit)) |

A value is bound to the row it belongs to. Moved to another row, or to another
tenant's row, it does not open. Each namespace has a key of its own, so what one
namespace sealed opens under no other namespace's key. One namespace can therefore
be [destroyed](./encryption-deletion.md#dropping-a-namespace) while the others keep
every value.

A statement can fetch keys only for the namespaces it may read: its own, and any it
names with `USE NAMESPACE` that its session may read. The store checks every read and
write against that list. [Encryption design](../architecture/encryption-design.md#key-views)
describes the check.

## What is not encrypted

**The shape of the graph.** A database sorted by key cannot encrypt its keys and
still sort them: a key that sorts correctly under encryption is order-preserving
encryption, which is broken. A copy of the disk therefore shows:

- which node and relationship ids exist;
- which label and relationship-type **tokens** each carries, as numbers, not names;
- which nodes connect to which, by id;
- when each row was written, and what was deleted;
- roughly how large each value is.

It shows no property value, no property name, and no label or type name.

**The names in graphs created before encryption.** A graph whose schema dictionary
was written before its directory was encrypted keeps its names in the clear. New
values in it are encrypted. Its label and property names are not.

**The running server.** The process holds the keys and the plaintext it serves.
Whoever controls the server, or can read its memory, reads everything. A
confidential virtual machine can keep the server's memory from the machine's host,
but not from root inside the machine, and only under strict conditions: the binary,
the configuration and every file it names must be measured or on a disk released
against the attestation, and nothing the server writes in the clear may reach the
host. Engram neither makes nor checks the attestation.
[Security posture](security-deployment.md#the-running-server-and-its-host) sets those conditions out.

## Who can read what

| someone who has… | without encryption | with encryption at rest | and column encryption |
|---|---|---|---|
| a stolen disk or an old SSD, with the unlock material elsewhere | everything | the shape | the shape |
| a stolen disk of a default install, whose generated keystore and unlock file share it | everything | **everything** | **everything** |
| a copy of the data directory, or a backup of it | everything | the shape | the shape |
| a replica's files | everything | the shape. The replica still verifies the hash chain, which needs no key | the shape |
| a valid login | what its grants allow | the same | the same, **without the encrypted columns it holds no `DECRYPT` on** |
| only the tenant keys, handed to a replica, backup or change-data-capture operator | everything | everything | everything **but the encrypted columns** |
| a login that exports | what its grants allow | the same. The export is streamed in the clear, or written to a file sealed under the graph's key unless it asks for the clear | the same, **without the encrypted columns it holds no `DECRYPT` on** |
| a login **and** the data files | everything | what the login allows | what the login allows |
| root on the running server | everything | everything | everything |
| the host of a confidential virtual machine, under the conditions in [Security posture](security-deployment.md#the-running-server-and-its-host) | everything on the machine's disk, unless the machine encrypts it | at most the shape, plus the timing and size of disk and network traffic | the same |

Two rows need care:

- **Only the tenant keys** is rarely a real deployment. Column keys live in the same
  key table and are wrapped by the same custodian, so whoever holds the keystore and
  its unlock material, or the OpenBao access, holds both. This release has no way to
  hand out the tenant keys alone.
- **The host of a confidential machine** gets past the attestation, and reads
  everything, if it can change the server's binary, its configuration or a file the
  configuration names.

## Who can change what

Encryption also limits what someone who can **write** the data files, and holds no
key, can make the server believe. They cannot make it accept a value, a row, an
index or a grant it did not write.

| what they try | what happens |
|---|---|
| put a value in the clear into the log or a segment file | refused by name where it is read back. The server writes every value with something in it sealed |
| add or change rows that hold no value (adjacency, label membership) in a segment file | refused. Every hash in a segment file is keyed: each block's, the index's and the footer's |
| replace a whole segment file with one written without the keys | refused |
| change or insert a record in the write-ahead log | the boot is refused by name. Each batch the server makes durable ends in a keyed beacon over the hash chain |
| add records after the log's last beacon | dropped, as a record a crash cut short is. No sync covered them, so none was acknowledged. The boot says how many |
| strip every beacon from the log | the boot is refused, not the log emptied |
| plant a range-index file in the clear | refused and deleted, and the index is rebuilt from the graph's rows |
| swap or edit a derived-structure sidecar | refused. Its table of contents carries a check under its graph's namespace key, and the graph builds its traversals from its rows |
| plant a grant in the security catalogue | never applied. Catalogue rows are sealed values, and a row filed under any other key refuses the boot, naming it |
| delete the encryption marker, so the directory looks like a plaintext one | the boot is refused. The key table records the directory, and its files show what it is (see [Encrypting an existing directory](./encryption-migration.md#it-is-one-way)) |
| cut a backup short and rewrite its manifest to match | refused by `verify-backup` and `restore` given the keys. The manifest carries a keyed check, and one whose check was removed is refused with or without the keys (see [Backup and restore](backup-restore.md#runbook-a-resident-server)) |

**What they can do is delete and roll back**: remove rows or whole files, cut the
log back, or put an older copy of a file in its place. Nothing inside a data
directory can prove it is the newest the server wrote. Noticing that takes evidence
kept elsewhere: the [audit trail](../reference/configuration-audit.md#audit), whose own
beacons belong where the data's writer cannot reach them.

## When a key cannot be had

A key is **destroyed** or **unavailable**, and the server never confuses the two.

- A value whose key was **destroyed** reads as absent. That is the intended result
  of a [shred](./encryption-deletion.md), the destruction of a key to delete what it
  sealed.
- A value whose key is **unavailable**, because its key manager does not answer,
  fails the statement with `Neo.TransientError.General.DatabaseUnavailable` and
  "keys unavailable". Drivers retry it. The server goes on serving, and nothing falls
  back to plaintext.
- A value that **does not authenticate**, because it was changed or moved from
  another row, is refused as corruption.

With the built-in keystore the keys are unwrapped in process, so a key is
unavailable only when the keystore or its table cannot be read. With OpenBao see
[What needs OpenBao to answer](./encryption-openbao.md#what-needs-openbao-to-answer).

## What the server refuses to serve

| situation | what is refused |
|---|---|
| encrypted data without its keys | the boot. A log of sealed values does not replay without the keys that sealed it, and a sealed value is never answered as plaintext |
| a directory that has been encrypted, with `at_rest = false` | the boot, even if the directory was since emptied, while the key table records it |
| a directory that holds data and whose marker is gone | the boot, under every setting |
| a directory encrypted by a development build from before keys per namespace | the boot. Its values are sealed under its tenants' keys, which this release does not open. Re-create it |
| a graph whose unique-constraint markers cannot be moved to the keyed form, for example because its key manager does not answer | that graph |
| a graph whose encrypted properties cannot be installed as it opens | that graph. Served without them, it would hand every session the values they withhold, and store new ones in the clear |

For the last two, the server's log names the graph and the reason. The tenant's
other graphs, and every other tenant's, are served. The graph is tried again when it
is next opened, no sooner than two seconds later, and at the next start. If it is
the **default graph**, the start itself is refused.

## What it costs

A value is sealed once, as it reaches disk. It is opened when a read takes it from
disk-backed storage. A block of paged storage is cached as it is on disk, so a block
that serves one row costs one open. A read served from memory costs nothing.

The write-ahead log pays one seal per written value, outside the lock the log is
appended under. A value grows by 34 bytes. Empty values are not sealed, and most of a
graph's index rows are empty. The keyed hashes that authenticate them cost what the
unkeyed ones they replace did, and the log's beacon is one keyed hash and one record
of 115 bytes per batch made durable.

Measured on one machine, same binary, rounds interleaved:

| | without | with |
|---|---|---|
| a Cypher `CREATE` of one node with four properties | 8.2 µs | 8.4 µs (+2%) |
| a point `MATCH` | 14.0 µs | 14.7 µs (+5%, within the runs' range) |
| a random read from paged storage behind a small cache | 19.4 µs | 18.1 µs (no measurable cost) |

The store-level write, a bare 96-byte value logged in memory, is the worst case:
about 200 ns more per value, which is the AES-GCM seal itself.

If your nodes or relationships are wide and your queries read few of their
properties, consider
[`--seal-wide-records-in-chunks`](../reference/cli.md): a paged store then opens only
the chunks that hold the properties a query reads. It is off by default.

## In the source

| what | where |
|---|---|
| The boundary, what stays in the clear, what a keyless writer cannot do | `AtRest` in [`crates/engram-store/src/at_rest.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/at_rest.rs) |
| The log's beacons | `BeaconKind` in [`crates/engram-log/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-log/src/lib.rs) |
| Checking the log as a store opens | `authenticate_log` in [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs) |
| Every file writer, and whether its file holds values | [`xtask/file-writers.txt`](https://github.com/dsamford/engram/blob/main/xtask/file-writers.txt) |
| Test: a writer without the keys | [`a_keyless_file_writer_cannot_make_the_server_accept_what_it_did_not_write.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/a_keyless_file_writer_cannot_make_the_server_accept_what_it_did_not_write.rs) |
| Test: encryption at rest in the store | [`crates/engram-store/tests/encryption_at_rest.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/encryption_at_rest.rs) |
