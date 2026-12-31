# The audit trail

The audit trail records who logged on, what was refused, what administrators did and
which keys were used, on a hash-chained, sealed file that shows when it has been
altered. It is on by default. Read this page to learn what it can prove and what to do
when a server refuses it. Its settings are under
[`[audit]`](../reference/configuration-audit.md#audit).

## The common case

For a server with `--data-dir /var/lib/engram/data` and
`--config /etc/engram/engram.toml`, the chain is `/var/lib/engram/data.audit/audit.wal`
and its beacons are in `/etc/engram/`. Put the beacons on another disk, and send the
records to your collector:

```toml
[audit]
beacons = "/var/lib/engram-beacons/audit.beacons"

[[audit.export]]
kind    = "syslog"
address = "siem.example:6514"
tls     = true
ca      = "/etc/engram/siem-ca.pem"

[[audit.export]]
kind = "jsonl"
path = "/var/log/engram/audit.jsonl"
```

Both go on where they stopped after an outage or a restart. Records wait for them [up to a
bound](../reference/configuration-audit.md#what-waits-for-an-export). Keep the file too:
syslog has no acknowledgement, so nothing proves that a collector received a line.

Check a chain at any time, without a server and without changing it:

```sh
engram-server audit verify /var/lib/engram/data.audit --config /etc/engram/engram.toml
```

It ends with `verdict:  the chain stands`, and exits 0, when every record verifies and
the latest beacon authenticates.

**No statement reads the trail.** The `auditor` role reviews roles, grants, requests and
holds. The records themselves are read from the export.

## How a record is made

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Session
    participant T as Trail
    participant D as Chain on disk
    participant B as Beacons, elsewhere
    C->>S: LOGON, a denied statement, or administration
    S->>T: record
    T->>D: sealed, chained, synced
    D-->>S: durable
    S-->>C: the answer
    T->>B: a keyed beacon: length and head of the chain
```

- **A record is on disk before the client hears the answer**, for a login's outcome, a
  denial, an administrative statement and a traced statement.
- **An administrative change runs only once its record is on disk.** A crash between the
  two leaves the record, never a change without one. A record not durable within two
  seconds refuses the change. A listing's record is on disk before its rows are sent.
- **An export target is sent a record only once the chain holds it on disk.**
- **A record the trail cannot take is a refusal, not a gap**, under the default
  `full_policy = "fail_closed"`: `Neo.TransientError.General.AuditUnavailable`, which a
  driver retries. `fail_open` serves what it cannot record, is a weakened default, and is
  refused by the production profile. A record the trail refuses is named in the server's
  log, with why.

## What is recorded

| class | records |
|---|---|
| `session` | connections opening and closing |
| `auth` | every login and its outcome, throttled logins, refused TLS handshakes with their cause |
| `denial` | every statement refused for want of a right or a step-up, and rate-limit refusals |
| `ddl` | administrative statements that change something, and listings |
| `key` | keys made, unwrapped, rotated, bound, destroyed, or unavailable |
| `config` | the effective configuration at each boot with every weakened default, and each certificate reload |
| `privileged` | requests, approvals and withdrawals, `REVOKE SESSIONS`, traces, backups, legal holds, erasures, rotations of the trail, export outages |
| `data_access` | reads of a column under `AUDIT READS`, and exports |

A statement that was allowed records nothing, unless it read a column under
[`AUDIT READS`](./encryption-columns.md#reads-on-the-record), exported, was traced, or made or
unwrapped a key.

**What a record says.**

- An administrative statement names what it acted on: a role and its realm, the grant and
  its condition, a namespace, a key, an organisation, a column. `REVOKE SESSIONS` is
  recorded without the identity it named.
- A subject, a client's address and the account a failed login claimed are **pseudonyms**.
  A sealed table beside the chain maps each back. The export resolves them unless
  `export_subjects = "pseudonymous"`.
- A statement is a digest. **Its text and parameters are never recorded.**
- A record belongs to the realm acted in: a data statement's to its session's realm, an
  administrative statement's, refused or not, to the realm it names. The server's own acts,
  and everything before a login, are in realm 0.

**A client's own words can be personal data.** A password typed into the user field is
claimed as an account name, and is kept in the sealed table and named by a resolving export.

### Refusals that repeat

The first refusal of each kind in a minute, from one address for each account it claims or
from one identity, is a record of its own. The rest in that minute are counted into one
record, written when the minute ends, with a `count`. An address's failures are counted
apart for four accounts in a minute, and together past that, in one record naming the latest.
A crash loses the count of the minute it falls in, never a first.

### Records that can be dropped

Records nobody waits for (sessions opening and closing, keys made and unwrapped) are dropped
when there is no room, rather than refused. The next record written says how many were lost
(`dropped`, `dropped_since`). A key's record is not waited for, so a crash between a key's use
and its record leaves a use the trail does not show. A **scheduled** key rotation is recorded
after it runs, so a crash in between leaves that rotation unrecorded.

A flood of refusals fills its own share of the trail's queue and no tenant's. See
[Limits](./security-tenancy.md#limits) and the `queue` setting under
[`[audit]`](../reference/configuration-audit.md#audit).

## What the chain and its beacons prove

Each record's hash covers the one before it, so changing, inserting or removing a record in
the middle breaks the chain. A cut at the end does not: the start of a valid chain is valid.
**Beacons** close that gap. A beacon states the chain's length and last hash under a MAC, and is
kept somewhere else. One is published at least every 100 records and within 60 seconds of the
chain advancing (`beacon_every`, `beacon_interval_secs`), and when the server stops on a signal.

| what someone does | caught |
|---|---|
| alters, inserts or removes a record inside the chain | yes: the chain breaks |
| cuts the end of the chain, or deletes the file | yes, back to the last beacon |
| forges a beacon for a cut chain | yes: it does not authenticate under the audit key |
| puts an older beacon back at the end of the beacon file | yes: the file attests less than it did |
| deletes the beacons | yes: a chain with records and no beacons is refused |
| cuts the end after a kill, a crash or a power loss | **not** for the records since the last beacon: up to 60 seconds, or 100 records |
| cuts the beacon file back to an earlier beacon **and** the chain to match | **no** |

So keep the beacons where the chain's writer cannot truncate or rewrite them: on storage that
only appends, or on another host. A beacon that cannot be published stops the trail taking
records until one is.

SIGTERM, SIGINT, and on Windows Ctrl-Break, a console's close, a logoff, a shutdown and a service
stop, make the queued records durable and publish a beacon before the process exits. See
[Restarting](./operations.md#restarting).

After the audit key rotates, new records are sealed under its new generation.

## When a server refuses its trail

A boot that finds a chain damaged, cut short, rewritten, without beacons, or starting where no
record says it should, refuses and changes nothing. Only a last record left incomplete by a crash,
which was never acknowledged, is discarded.

1. **Look.** Run `audit verify` with the `--config` the server boots with. It checks every record,
   the latest beacon and where the chain starts.

   | exit | means |
   |---|---|
   | 0 | the chain stands under the audit key |
   | 1 | it does not stand, or there is no chain |
   | 2 | a usage error, or the configuration or audit key could not be read |
   | 3 | it stands against beacons compared without the key (`--beacons` alone), which a forger could have made |

2. **Decide whether to restore it.** A power loss on storage that reorders writes can damage a chain
   with nobody tampering. If you have a copy of the chain that verifies, put it back.
3. **Otherwise set it aside.** `audit quarantine` moves the chain aside byte for byte as
   `audit.wal.quarantined-<ms>`, and starts a new one whose first record names it and the last hash
   that verified. The act is itself on the record. Stop the server first.

```sh
engram-server audit quarantine /var/lib/engram/data.audit --config /etc/engram/engram.toml
```

[`[audit]`](../reference/configuration-audit.md#audit) covers where each command finds its beacons and key,
and the cases of a missing chain.

## Retention, holds and erasure

- Records are kept at least 365 days (`retention_days`), or a class's own `retention`, and dropped
  oldest first. A record kept longer keeps every record after it.
- A [legal hold](./administration-legal-holds.md) keeps a realm's records past their retention.
- [`ERASE SUBJECT`](./administration-legal-holds.md#erasure) unlinks a subject from its records in
  every realm, while the chain still verifies.

## A server with no trail

With `enabled = false`, or in memory with no `dir` to keep a trail in, a server records nothing. It
says so at every boot, and refuses to start off loopback unless the file says
`allow_unaudited = true`.

## In the source

| What | Where |
|---|---|
| Record types, their classes and names | [`crates/engram-audit/src/record.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-audit/src/record.rs): `AuditEvent`, `EventClass` |
| The chain, beacons and their checks | [`crates/engram-audit/src/log.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-audit/src/log.rs): `AuditLog`, `BeaconCheck` |
| Pseudonyms | [`crates/engram-audit/src/subjects.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-audit/src/subjects.rs) |
| The trail's thread, shares, `audit verify` and `audit quarantine` | [`crates/engram-server/src/audit.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/audit.rs): `verify_command`, `quarantine_command` |
| Export targets | [`crates/engram-audit/src/export.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-audit/src/export.rs) |
| Tests | [`the_audit_trail.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/the_audit_trail.rs), [`an_authorization_denial_is_durable_before_its_failure_reaches_the_client.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/an_authorization_denial_is_durable_before_its_failure_reaches_the_client.rs), [`a_terminated_server_publishes_a_shutdown_beacon.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/a_terminated_server_publishes_a_shutdown_beacon.rs) |
