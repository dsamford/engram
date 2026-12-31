# Audit trail settings

The audit trail is a hash chain of security events: logins, denials,
administration, key use. This page lists the keys of `[audit]` and
`[[audit.export]]`, and says where the files go. Two pages say what the settings
act on:

| page | answers |
|---|---|
| [What the trail records](./configuration-audit-records.md) | which events are recorded, what a record holds, what happens when the trail is full, retention and erasure |
| [Verifying the chain](./configuration-audit-chain.md) | how truncation is caught, why a boot refuses a chain, and what to do about it |

**The trail is on by default.** A file with no `[audit]` section keeps one, with
every key at its default. A production file usually sets one key, because the
beacons belong on another filesystem than the chain:

```toml
[audit]
beacons   = "/mnt/engram-beacons/data.beacons"
retention = { session = 30, key = 730 }

[[audit.export]]
kind    = "syslog"
address = "siem.example.com:6514"
tls     = true
ca      = "/etc/engram/siem-ca.pem"
```

```mermaid
flowchart LR
  E["Events from sessions"] --> Q["queue"]
  Q --> C["audit.wal: sealed, hash-chained"]
  C --> B["beacon file: attests length and head"]
  C --> X["exports: JSON Lines, syslog"]
  C --> S["subject table: pseudonym to identity"]
```

## `[audit]`

| key | type | default | accepted values | effect |
|---|---|---|---|---|
| `enabled` | bool | `true` | | keep the trail. `false` is a **weakened default**, refused off loopback unless `allow_unaudited` is set, and always under [`"production"`](./configuration-profiles.md#profile) |
| `allow_unaudited` | bool | `false` | | serve off loopback with no trail. The boot still reports the missing trail |
| `dir` | path | `DIR.audit/`, beside the data directory `DIR` | | the chain (`audit.wal`), its key table and its subject table |
| `beacons` | path | see [Where the files go](#where-the-files-go) | | the beacon file. Put it on a different filesystem from `dir`, best on storage that can only be appended to. On the chain's filesystem it is a **weakened default**, refused under `"production"` |
| `beacon_every` | records | `100` | `0` is taken as `1` | how many records may become durable before a beacon is published. The trail's pass that reaches this many publishes one, however many records it holds |
| `beacon_interval_secs` | seconds | `60` | 1 to 3600 | how long a chain that has advanced may go without a beacon. After a kill, a crash or a power loss, this much of the chain's end can be cut unseen. Above `300` is a **weakened default**, refused under `"production"` |
| `retention_days` | days | `365` | | how long records are kept [at least](./configuration-audit-records.md#retention-is-a-minimum). `0` is a **weakened default**, refused under `"production"`: the next rotation drops every record that no class's own retention keeps and every export has been sent |
| `retention` | table | `{}` | days per class: `session`, `auth`, `ddl`, `denial`, `key`, `config`, `privileged`, `data_access` | a class's own retention, in place of `retention_days`. `0` for a class is a **weakened default**, refused under `"production"` |
| `rotation_interval_secs` | seconds | `3600` | 1 to 86400 | how often the trail drops records past their retention. A rotation due while records wait is put off by at most one interval, then made anyway and counted in `engram_audit_rotations_forced_total` |
| `full_policy` | string | `"fail_closed"` | `"fail_closed"`, `"fail_open"` | what happens when the trail cannot take a record in time: refuse what cannot be recorded, or serve it and count it. `"fail_open"` is a **weakened default**, refused under `"production"` |
| `queue` | records | `4096` | 1 to 1,048,576 | records the trail holds in memory before it is full. See [How the queue is shared](./configuration-audit-records.md#how-the-queue-is-shared) |
| `subjects_per_tenant` | identities | `10000` | 1 to 1,000,000 | how many identities each tenant's realm holds in the subject table. See [Sizing the subject table](#sizing-the-subject-table) |
| `export_subjects` | string | `"resolved"` | `"resolved"`, `"pseudonymous"` | whether exports name subjects, or carry only their pseudonyms |
| `export_outage_secs` | seconds | `300` | 1 to 86400 | how long an export target may fail to deliver before the trail [records the outage](#an-outage-is-on-the-chain) |
| `export_unsent_max_mb` | MiB | 1/64 of the memory the process may use, from 64 to 1024 | 1 to 1,048,576 | how much of the chain may [wait for an export](#what-waits-for-an-export) past its retention |

A value outside its range refuses the boot, naming the key.

## Where the files go

For `--data-dir /var/lib/engram/data` and `--config /etc/engram/engram.toml`:

| file | default place |
|---|---|
| the chain | `/var/lib/engram/data.audit/audit.wal` |
| the beacons, with a configuration file | `/etc/engram/data.audit-1a2b3c4d.beacons`, in the configuration file's directory |
| the beacons, with no configuration file | `/var/lib/engram/data.audit.beacons`, beside the chain |

`1a2b3c4d` stands for eight hex digits of a digest of the chain's full path, so
two data directories of one name served with one configuration file keep beacons
of their own. Moving the data directory changes the digest: move the beacon file
to its new name too, or set `beacons`.

**A read-only configuration directory refuses the boot**, naming the beacons, as
when the file is mounted from a Kubernetes ConfigMap or Secret. Point `beacons`
at persistent, writable storage. It must outlive the process: beacons on storage
a restart empties, such as an `emptyDir`, are missing at the next boot, and a
chain with records and no beacons is refused too.

**The trail needs a key.** Its records are sealed under an audit key held by the
keystore: the one `[keys]` names, or the one generated beside the data directory.

**A server with no data directory** has nowhere to keep a default trail. Unless
`[audit]` names a `dir` and `[keys]` names a keystore it keeps none, reports a
weakened default, and refuses to start off loopback without
`allow_unaudited = true`. A `dir` with no `[keys]` and no data directory has no
key to seal under, and refuses the boot.

## Sizing the subject table

The subject table maps each pseudonym on the trail to the identity it stands for,
and keeps every entry until the identity is erased. `subjects_per_tenant` bounds
each tenant, and the server's own realm has no limit.

Past the bound, a login of an identity the realm does not hold is refused
(`Neo.ClientError.Security.Unauthorized`, saying the realm's subject table is at
its limit), and so is a grant of a role to one
(`Neo.ClientError.Statement.SemanticError`). An identity the realm holds still
logs on, and no other tenant is held back. An identity counts against the tenant
it belongs to, whichever graph its login names. `ERASE SUBJECT` gives its room
back.

Each identity held costs 370 to 450 bytes of memory and 112 bytes of the subject
table, as measured, and about 24 bytes more of memory for where it is on disk, as
counted from what the table keeps rather than measured. Nothing bounds the table
as a whole: at 10,000 tenants the default allows 100 million identities, about
42 GB of memory and an 11 GB table (see [Known limits](../known-limits.md)). The
table is written as it changes: a pass appends what it added, and an erasure
rewrites only the segment, at most 1 MiB, that held what it erased.

## `[[audit.export]]`

Each table is one target. Every exported line is one JSON object carrying the
record's `seq` and chain hash, so a collector can detect a gap on its own.

```toml
[[audit.export]]
kind = "jsonl"
path = "/var/log/engram/audit.jsonl"   # or "stdout"
```

| key | for | type | default | effect |
|---|---|---|---|---|
| `kind` | all | string | required | `"jsonl"`, or `"syslog"`: RFC 5424 over TCP, octet-counted (RFC 6587) |
| `path` | `jsonl` | path | required | the file, or `"stdout"` |
| `address` | `syslog` | `host:port` | required | the collector |
| `tls` | `syslog` | bool | `false` | send over TLS. Off loopback without it, records can be read and altered on the way: a **weakened default**, refused under `"production"` |
| `ca` | `syslog` | path | none | the authority the collector's certificate is verified against. Required with `tls = true` |

A `syslog` target also takes `server_name`, the name the collector's certificate
carries, when that is not the address's host.

Export is downstream of the chain and never authoritative. A collector's outage
never blocks a record or a reply.

- **Each target has a saved position**, its cursor, and goes on from it after a restart
  or an outage. A JSON Lines file is forced to disk before its position is saved.
- **A cursor belongs to a target's place** among the `[[audit.export]]` tables. Add a
  new target after the others: put first, it takes over the first one's cursor. A
  target at a new place is sent every record the chain still holds.
- **Syslog has no acknowledgement**, so nothing proves that the collector received a
  line. A line counts as handed over once its connection has stayed up for two
  seconds after it. After a lost connection or a restart, every later line is sent
  again. A collector can therefore receive a line twice, and tell by its `seq`.
- A connect, a TLS handshake or a write that waits ten seconds fails. A collector
  that takes the connection and never reads looks like one that delivers, until
  the connection's buffers fill and a write waits ten seconds.

### What waits for an export

**A record is kept until every target has been sent it**, even past its retention. A
target that was away goes on from its own saved position, after an outage and after a
restart.

What waits past its retention has a bound: `export_unsent_max_mb`, and never more than
a quarter of the free space on the chain's volume. Records within their retention do not
count toward it.

| at | what happens |
|---|---|
| three quarters of the bound | the server's log says so, then once an hour |
| the bound | the next rotation drops the oldest. The log says which target missed them, and an `export_lost` record on the chain names them |
| the bound, under a [legal hold](../using/administration-legal-holds.md) | nothing the hold keeps is dropped. The chain grows until the target takes the records or the hold is released |

An `export_lost` record carries `export_target`, the first lost `seq` in `from`, and the
first one kept in `below`. Watch `engram_audit_export_lost_total`, and compare
`engram_audit_export_unsent_bytes` with `engram_audit_export_unsent_max_bytes`.

**How much is enough?** An ordinary record takes about 150 bytes in the file, and
somewhat more in memory. At one record a second that is about 12 MiB a day, so 64 MiB
holds about five days, and 1 GiB about eighty.

### An outage is on the chain

A target that fails to deliver for longer than `export_outage_secs` is recorded
once, as an `export_outage` record filed under the system realm:

| field | meaning |
|---|---|
| `export_target` | its place among the `[[audit.export]]` tables, counted from 0 |
| `out_ms` | how long it has been out |
| `recovered` | `false` at the outage, `true` in a second record when the target delivers again |

A target receives both once it is back.
Outages are counted in `engram_audit_export_outages_total`, and
`engram_audit_exports_out` is the number of targets out now. Syslog sends an
outage's start, a record reporting a loss, and every refusal at warning severity.

A collector refused at its TLS handshake is named in the server's log with the
reason: its certificate has expired or is not valid yet, is not for
`server_name`, leads to no authority `ca` names, or holds a distrusted public key.
The log says so when the refusal starts, when its reason changes, and once a
minute while it lasts, and says when the collector is back.

## In the source

| What | Where |
|---|---|
| The keys, defaults and bounds | [`crates/engram-server/src/config.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/config.rs): `FileAudit`, `FileExport`, `default_beacons` |
| The trail's thread, its queue and its exporters | [`crates/engram-server/src/audit.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/audit.rs): `Shares`, `REPEAT_INTERVAL_MS` |
| Records, chain, subject table | [`crates/engram-audit/src`](https://github.com/dsamford/engram/tree/main/crates/engram-audit/src): `record.rs`, `log.rs`, `subjects.rs` |
| Tests | [`crates/engram-server/tests/the_audit_health_counters_appear_in_the_counters_line.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/the_audit_health_counters_appear_in_the_counters_line.rs) |
