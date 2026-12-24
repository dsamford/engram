# Encrypting an existing directory

A data directory that already holds plaintext keeps working, unencrypted, until its
configuration opts it in. Read this page before you do that, because it cannot be undone and
because the old plaintext does not vanish at once.

## Before you start

> **It is one-way.** An encrypted directory never serves in plaintext again.

1. **Decide where the keys live** and set up [`[keys]`](./encryption-keys.md). Without it the
   keys are generated beside the data, on its disk.
2. **Check which mode you run.** It decides what happens to the old plaintext:

   | mode | the plaintext already on disk |
   |---|---|
   | `--paged-dir` | segments are rewritten under the keys before the first boot serves. The log's old records go at the checkpoint behind that boot's spill |
   | `--data-dir` | **the write-ahead log keeps every record from before the switch, in the clear, for good.** It is the directory's whole history and is never checkpointed |

   For a `--data-dir` directory, serve it as a paged one instead (`--paged-dir`, or the
   library's `Options::paged`), or rebuild it into a fresh
   directory. `profile = "production"` refuses the switch.
3. **Plan the time.** The first boot of a paged directory takes as long as one full
   compaction before it serves.
4. **Find the old copies.** Backups, replicas and snapshots taken before the switch keep the
   plaintext they were taken with. Destroy the ones you do not need.

## Turning it on for an existing directory

```toml
[encryption]
at_rest = true
```

Then boot. The server says it is adopting the directory's plaintext, and from then on every
new write is sealed.

### What the first boot does

1. It records in the key table that the opt-in has begun.
2. It closes the write-ahead log off with a keyed beacon over every record in it.
3. It rewrites a paged directory's segment files under the keys.
4. It marks the directory encrypted.
5. It moves the security catalogue (roles, grants, bindings) to sealed rows, in one step,
   before the first session.
6. It moves each graph's unique-constraint markers to a keyed form, before that graph serves
   its first statement.

A crash before step 4 leaves the directory to be adopted again at the next boot from the same
path. Moved elsewhere before that boot, it is refused, as a directory whose marker was deleted is. From the boot after the switch on, a value in the clear that the adoption did not cover
is refused (see [Who can change what](./encryption-guarantees.md#who-can-change-what)).

**What anyone wrote into the directory before the switch cannot be told apart from its
history**, so it is adopted with the rest.

### What stays in the clear

- **A `--data-dir` log's old records**, as above, except superseded versions that a later
  [history purge](./encryption-deletion.md#the-history-purge) drops. Every boot reports how
  many remain, among the weakened defaults. The production profile refuses such a directory
  as well as the switch.
- **A paged directory's log**, until its next checkpoint. Its boots say so until then.
- **The label, relationship-type and property names of existing graphs.** Only a graph created
  with encryption on has its names sealed.

### The security catalogue

Every catalogue row written in plaintext is rewritten sealed, under a keyed name, so a later
`REVOKE` or `DROP ROLE` finds it and the next boot does not bring it back.

If the catalogue holds two rows for one fact, the boot is refused and the fact is named. The
one exception is a plaintext row beside a sealed row of the same fact: the sealed one is the
later, so it is kept, and the boot asks you to review `SHOW ROLES` and `SHOW PRIVILEGES`.

### Unique-constraint markers

A marker is a row whose key is a digest of a value that a constraint holds unique. Written in
the clear, anyone holding the files could test a guessed value against that digest. So each
marker is rewritten under a digest keyed by its graph's namespace key.

- A session that opens a graph being moved waits for that graph alone. Other graphs are served
  meanwhile.
- Every start also moves, in the background, declared graphs that no session opens.
- A start stopped part way finishes the move at the next one. A duplicate is refused under
  either form meanwhile.
- Once they are moved, the whole store is compacted, so the old rows leave the files.

If a graph's markers cannot be moved, for example because its key manager does not answer, that
graph is not served. See
[What the server refuses to serve](./encryption-guarantees.md#what-the-server-refuses-to-serve).

## It is one-way

An encrypted directory carries a marker file, `encrypted-at-rest`. It refuses to start with
`at_rest = false`: its sealed values would not open, and new ones would be written in the clear
beside them.

Anyone who can write the directory can delete that marker, so the server does not rely on it
alone:

| evidence | what it shows |
|---|---|
| the key table, which records the directory by its full path | the directory was encrypted at this path |
| the directory's own files: a segment hashed under the store's key, a keyed beacon, or a sealed value in the log | the directory was encrypted, wherever it was moved or copied |

A directory that holds data, has lost its marker and shows either sign is refused at the boot
**under every setting**, naming what was found. Otherwise it could be served in plaintext, or
opted in again together with whatever someone had put in it.

**If you meet that refusal:**

- after a move or a copy that lost the file, put the marker back. With it, a sealed boot
  refuses anything in the directory that was not sealed;
- otherwise restore the directory from a backup;
- if an offline tool such as `engram-server export` says the opt-in was begun and not
  finished, boot the server on the directory with its keys. Do not put a marker back by hand.

An emptied directory holds nothing to adopt, so it is served encrypted and marked again. With
`at_rest = false` it is refused while the key table records it.

**The limit of these checks.** Someone without the keys could rewrite every segment under an
unkeyed hash, rewrite the log without its beacons, and write each sealed value again as one in
the clear. Moved to another path, such a directory shows none of these signs and is taken for
one never encrypted.

The boot reads the segment files' footers and the head of each log record to decide, not every
value. The opt-in that follows reads every value it adopts, checks every beacon the log holds,
and refuses by name a sealed value where a store that does not seal could not have written one.

## In the source

| what | where |
|---|---|
| The decision, the marker and its record | `prepare_with_log_dir`, `prepare_resident`, `complete_opt_in`, `MARKER` in [`crates/engram-server/src/at_rest.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/at_rest.rs) |
| Adopting what the directory holds | `set_opting_in` in [`crates/engram-store/src/at_rest.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/at_rest.rs) |
| Reading a directory's files for signs of encryption | `sealed_at_rest_evidence` in [`crates/engram-store/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/src/lib.rs) |
| Keyed unique-constraint markers | [`crates/engram-graph/src/constraint_key.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/constraint_key.rs) |
| Tests | [`a_sealed_data_directory_cannot_be_served_in_plaintext.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_sealed_data_directory_cannot_be_served_in_plaintext.rs), [`an_opt_in_refuses_a_value_sealed_at_rest_it_would_adopt.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/an_opt_in_refuses_a_value_sealed_at_rest_it_would_adopt.rs), [`unique_markers_are_keyed_once_the_directory_is_encrypted.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/unique_markers_are_keyed_once_the_directory_is_encrypted.rs) |
