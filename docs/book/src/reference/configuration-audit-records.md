# What the audit trail records

This page says which events reach the trail, what a record holds, what happens
when the trail cannot take one, and how long records are kept. The settings are
in [Audit trail settings](./configuration-audit.md).

In short: every login, refusal, administrative statement and key event is
recorded. An ordinary allowed statement is not. Statement text and parameters
never are.

## Event classes

`retention` under `[audit]` sets a retention for each class.

| class | records, by the name the export gives them |
|---|---|
| `session` | `session_opened`, `session_closed` |
| `auth` | `auth_succeeded`, `auth_failed`, `tls_refused`, `login_throttled` |
| `denial` | `denied`, `rate_limited` |
| `ddl` | `ddl`: administrative statements |
| `key` | `key`: keys made, unwrapped, rotated, destroyed or unavailable |
| `config` | `config`: the effective configuration, and certificate reloads |
| `data_access` | `data_access`: reads of a column marked `AUDIT READS`; `export` |
| `privileged` | `privileged`, `rotated`, `erased`, `legal_hold`, `quarantined`, `export_outage`, `export_lost`, `numbers_skipped`, `parties_let_go` |

## What each event says

### Boot and configuration

- The first record of every boot is the effective configuration: its source (the
  file's path, `inline configuration text`, or `built-in secure defaults`), its
  digest, every weakened default, and each realm held by a customer key the
  configuration no longer declares.
- A certificate reload that takes effect is a `config` record whose `source` is
  `tls reload` or `tls renewal from OpenBao PKI`. Its `digest` is the SHA-256
  fingerprint of the certificate now served: what
  `openssl x509 -noout -fingerprint -sha256` prints, in lower case and without
  colons. Its `inputs` hold the SHA-256 of `admin_client_ca`, `client_ca` and
  `crls` (the files read one after another, in the order listed), so a changed
  bundle shows though the certificate did not change. The record is on disk before
  a handshake is served under it. If the trail does not take it, the reload is
  tried again at the next check.

### Connections and logins

- A refused TLS connection is recorded before it closes, with its `cause`: no
  certificate, or one that has expired, is revoked, is from no trusted authority
  or cannot be read. A handshake refused while the connection is told it is past a
  connection limit is recorded as the connection closes, without waiting for the
  disk.
- Sessions are recorded as they open and close. The opening names where it came
  from, as a pseudonym: a client's address, `in-process`, or `forwarded:` and the
  label the program gave it.
- Every login and every throttled attempt is recorded. A failure names the address
  it came from and the principal its credential claimed: a token's issuer and
  subject, a password's account name under the issuer `local`, or a certificate's
  identity under the issuer `certificate`. A name is kept to its first 256 bytes,
  and a credential too long to be read claims nobody.
- The export gives those as the pseudonyms `source` and `claimed` and, where it
  names subjects, `source_address`, `claimed_issuer` and `claimed_subject`.
- A single sign-on login that left entries of its token's metadata out says how
  many, as `metadata_not_taken`.
- With `mode = "off"`, a statement refused for its connection's client certificate
  is an `auth_failed` record of scheme `session`, its reason
  `client certificate revoked` or `client certificate expired`.

### Refusals a client repeats

A refused handshake, a failed or throttled login, and a denial can be repeated as
fast as a client can send. The first of each kind in a minute, for one source and
account or one identity, is a record of its own, on disk before its reply. The
rest of that minute are counted into one record, which carries the latest of them
and a `count`. A record without a `count` stands for one.

The count is written when the minute ends, when the server stops, or before a
subject is erased. A crash loses the count of the minute it falls in, never a
first refusal. While the trail cannot write, a repeated refusal is answered as the
trail's unavailability rather than counted.

| kept apart in one minute | past it |
|---|---|
| one identity's denials in its own realm and four others | one record, under the system realm |
| one source's failed logins under four accounts | one record, naming the latest account |
| 4,096 sources before login (64 in each group of addresses), 256 in each realm | each refusal is recorded on its own, within its share of the queue |

### Administration

Every [administrative statement](../using/administration.md), dual-control request
and approval is recorded, and names what it acted on:

| field | for |
|---|---|
| `role`, `role_realm` | a statement on a role, a grant or a binding |
| `effect`, `action`, `resource`, `condition`, `valid_until_ms` | a grant, a deny or a revoke. A revoke of both has no `effect` |
| `grantee`, `grantee_issuer`, `grantee_subject` | `GRANT ROLE` and `REVOKE ROLE`. The last two only where the export names subjects |
| `target_realm`, `namespace` | keys, legal holds, namespaces, columns |
| `organisation`, `org_issuer` | `BIND ORG` and `UNBIND ORG` |
| `column_key`, `property` | column statements |

A statement that changes something is on disk before the change is made. A crash
in between leaves the record without the change, so nothing is ever changed that
the trail does not show. A listing, such as `SHOW ROLES`, is on disk before its
rows reach the client.

### Keys

- Every key the server **makes** is a `key` record with the `op` `create`, and
  every key it **unwraps** because it did not hold it in memory has the `op`
  `unwrap`. The record names `key_realm`, `namespace` for a namespace's own key,
  and the generation as `epoch` (`4294967295` for a stable key or a namespace's own
  key). A key a client's statement used names its `connection`. One the server used
  for its own work names none.
- These records are dropped, not refused, when their share has no room, and nothing
  waits for them. They are written with the next record or within a second, so a
  crash can leave a key the trail does not show. Checking that OpenBao still answers
  for a held key is not recorded, nor is the rewrap a root rotation makes.
- Keys used as the server started, before the trail opened, are recorded as it
  opens: up to 1,024 of them, with any more reported as dropped. The audit key itself
  is not recorded, since the trail's opening is on the trail.
- Every **rotation and destruction** is recorded. A scheduled rotation is recorded
  after it runs, so a crash in between leaves one the trail does not show. The server
  waits up to ten seconds for that record. If the trail does not take it, the
  server's log names the key and its new generation, and the rotation stands. A
  stop cuts these waits short, and no new rotation begins.
- A column key's record names its graph and `column_key`. `DROP COLUMN KEY …
  CASCADE` also carries `values_deleted`, the values still in the clear that it
  deletes, counted before it is made. If the key's properties change after the
  count, the drop is refused before it destroys anything.
- A realm whose keys are unavailable gives one record for each outage, with the `op`
  `unavailable` and the `reference` clients were told.

A start that finishes work a stop interrupted records each step first, as the
server's own `key` record. If the trail does not take the record, the step waits
for the next start:

| `op` | what the start finishes |
|---|---|
| `destroy column key resumed at boot` | a `DROP COLUMN KEY … CASCADE`, with `values_deleted` |
| `reseal column key resumed at boot` | a reseal, whose end destroys the key's old generations |
| `delete shredded values at boot` | values of a shredded property its `ENCRYPT` never rewrote, with `column_key` and `values_deleted` |
| `destroy column key generations of a dropped namespace at boot` | generations a namespace's drop left live, naming the `namespace` |
| `destroy a column key generation whose catalogue commit did not land, at boot` | a generation a statement made and did not record, naming its `epoch` |

### Statements

- Every read of a column marked [`AUDIT READS`](../using/encryption-columns.md#reads-on-the-record).
- Every statement traced by the [trace marker](bolt-statements.md#tracing-one-statement), as a
  `privileged` record with the `op` `TRACE`, on disk before its reply. A traced
  statement whose record is refused is not run, and fails with
  `Neo.TransientError.General.AuditUnavailable`.

### Losses

A record dropped for want of room takes no sequence number. The next record the
trail writes reports the loss: `dropped`, how many were lost, and `dropped_since`,
the last record on disk when the first of them was. A loss nothing follows within
about a second gets a `privileged` record of its own, with the `op`
`audit events dropped`. A record offered as the trail stops is reported the same
way by the trail's last record, and under `fail_closed` its caller is refused.

### A change that was not made

A change that cannot be taken back is on the trail before it is made. If the trail does not confirm that record, the change is
refused, but the record can stand on the chain. The trail then adds a `privileged` record, `change not made`, whose target
begins with `record N`, the number of the record it is about.

It follows within about a second. After a crash it can be missing. So read the last records before an unclean start as asked
for, not as made: the database itself says whether a change took effect. A legal hold the trail did not confirm **stands**, and
the statement says so.

## What is never recorded

Statement text and parameters never enter the trail. A statement is recorded as a
digest.

Subjects, client addresses and claimed principals are recorded as random
pseudonyms that nothing can recompute. A separate table, sealed like the records,
maps each back to what it stands for.

> **Warning.** What a client sent is kept by name in that table. A password typed
> into the user field is claimed as an account name, so it is kept there, sealed,
> and every export that resolves subjects names it. Set
> `export_subjects = "pseudonymous"` where such names must not leave the server.

A client chooses its address and what it claims, so the table bounds how many it
keeps. Before login there are 64 groups of client addresses, placed by a secret
key, and each keeps 192 addresses and claimed principals from failed logins, and
apart from them 64 addresses that only sessions' openings named. A tenant's realm
keeps 1,024 addresses of its own sessions' failed credentials. Past a bound, the
one named least recently is let go: its pseudonym no longer resolves, and its
records stay. A `parties_let_go` record counts them, as `sessions` and `logins`. A
flood from one group never costs another group or a tenant anything.

These entries are written at most every five seconds and as the trail stops, so a
crash loses the most recent ones, and their pseudonyms do not resolve.

## Which realm a record belongs to

- A statement's record is filed under the realm its session is bound to, and an
  administrative statement's under the realm it acts on, whether it was made or
  refused.
- A principal of several realms is recorded under the one it acted in.
- A session's close is filed under the realm it was bound to when it closed.
- A principal acting on a realm it does not belong to is pseudonymised under the
  system realm, so naming realm after realm mints no new pseudonyms.
- Everything before a login, and what a session bound to no graph does to the
  server itself, is filed under the system realm.
- An address has one pseudonym across every record from before a login. It is never
  the same as a principal's pseudonym, whatever a credential claims.

## When the trail cannot take a record

**A refusal is recorded before it is told.** A login's outcome and a denial are on
disk before the reply reaches the client, so closing the connection at the right
moment cannot lose the record. Only a counted repetition does not wait.

Under `full_policy = "fail_closed"`, the default:

| what cannot be recorded | what happens |
|---|---|
| a login | refused with `Neo.TransientError.General.AuditUnavailable` before its credential is checked |
| a record whose share of the queue is full | refused the same way, for that share only. Other tenants go on |
| anything, because the trail cannot write | new statements are refused until it catches up |
| an administrative statement's record, refused or not on disk within two seconds | the statement changes nothing, and fails the same way |
| a read of a column marked `AUDIT READS` | the statement returns none of its rows, and fails the same way |
| the same read, by a statement that also wrote outside an explicit transaction or under `--bulk-ingest` | it fails with `Neo.ClientError.Statement.ExecutionFailed`, saying its writes took effect, so no driver runs it again ([Errors](errors-conditions.md#security)) |
| the records of a turn of a session's messages, not on disk within two seconds of its end | every reply of the turn is withheld, and the connection is closed |

Drivers retry transient errors on their own. The trail refuses and does not wait,
so a full trail never stalls sessions that share a worker. The one wait is an
administrative statement's, for the sync of a record the trail has already taken.

Under either policy, a refused record that a caller waited for is named in the
server's log with its kind and the reason, at most once in ten seconds for each.

The trail's cost follows logins, denials, administration and key use. An allowed
statement that reads no `AUDIT READS` column, is not traced and makes or unwraps
no key records nothing.

### How the queue is shared

The `queue` is shared out, so that one tenant or one flood cannot take it all.

- **Each tenant's realm is one share**, and every client not yet logged on takes one
  share together. A share holds at most the queue divided by one more than the
  shares holding records, so one alone holds half of it.
- **Every tenant keeps a place besides the queue** for its first record, and 64 more
  are kept for the shares that are no tenant's. A tenant's first record is therefore
  never refused for want of room, however many tenants hold records. Places take
  memory only while records hold them.
- **The share before login is divided** among 64 groups of client addresses, an IPv6
  address placed by its /64, and each group among its clients. Clients behind one
  address, the IPv6 clients of one /48, and the program's own in-process sessions are
  each one client. One client holds at most half its group's part, so it fills none
  of them.
- **A share at its bound refuses its own records and nobody else's.** Before login, a
  full group refuses logins only from the addresses in it.
- **Records nobody waits for** (a connection opening or closing, a key made or
  unwrapped) are taken only while their share is under half of what it may hold,
  never take the last room, and hold at most half the queue together.
- A connection's opening is charged with its session's first record of its own, so
  a tenant's pool of connections from one address is not held to that address's
  part.

About ten clients in one group fill that group's part, and about ten in each of the
64 groups, some 640 in all, fill the whole share while the trail is stalled.

A queue too small to give each of the 64 groups four records is divided among fewer
groups, so a group's clients share at least four wherever the queue holds 24 or more.
A queue of 1 keeps no place apart. With
[`audit_aggregation`](./server-config.md#measurement-levers) off, no record is
charged to a share, and records nobody waits for may fill the queue.

## Retention is a minimum

The trail drops records only from the start of the chain, oldest first, and stops at
the first one that has not expired. Records are hash-chained, so none can go from
between two that stay. A record of a class kept longer therefore keeps every record
after it too. With `retention = { session = 30, key = 730 }`, an old session record
stays for as long as an older key record is within its 730 days.

**A legal hold keeps a realm's records past their retention.**
`SET LEGAL HOLD ON REALM r` stops every rotation at realm `r`'s oldest record.
`RELEASE LEGAL HOLD ON REALM r`, approved by a second security administrator, lets
the next rotation drop what the hold kept. The hold survives a restart. See
[Legal holds](../using/administration-legal-holds.md#legal-holds).

## An erasure unlinks a subject

`ERASE SUBJECT 'sub@iss'`, approved by a second security administrator, deletes the
subject's entries from the table in every realm, and the principal failed logins
claimed under its name. `ERASE SUBJECT 'address@source'` erases a client's address.

The records stay, verifiable and pseudonymous. No export written afterwards resolves
them, and the subject's next login gets a fresh pseudonym. An erasure is refused
while a legal hold keeps records that may name the subject. See
[Erasure](../using/administration-legal-holds.md#erasure).

How an erasure survives a failure:

1. The trail notes on disk that it is erasing, in `erasures.pending` in its
   directory. The note is sealed, and names each approved request and its subject. If
   the trail cannot write it, or the chain's file refuses every write, it refuses the
   erasure and erases nothing.
2. It records the erasure, then an `erasure made for request` record naming the
   request's id. An approval of the same request after a restart finds that record
   and erases nothing again.
3. It rewrites the table without the subject, and confirms.

| what went wrong | what you see |
|---|---|
| the erasure's records did not reach the disk | answered as not confirmed, naming the failure. The table is not written until they do. If the server stops first, the next start makes an approved erasure in full from the note, however many of its records reached the disk |
| the records are on disk and the beacon could not be published | the table is written at once. The answer says it is not confirmed, and why |
| the trail erased and could not append the `erasure made for request` record | answered as not confirmed, since it may be done |
| a stop or a crash between the records and the table | the next start finishes it before the server serves, recording each pseudonym as `erasure finished at boot`. If it cannot write the table, or the note does not open under the audit key, it refuses to start and keeps the note |
| a stop or a crash with only some of an approved erasure's records on the chain, or none | the next start makes the erasure in full and records it as made for its request. Approved again, the request is settled and erases nothing. If a legal hold now keeps records that may name the subject, the start leaves the erasure undone and logs it, and the request stays pending |
| the same, for an erasure made at once with `dual_control = false` | the next start finishes only what the chain records. If no record reached the disk, the subject stays linked: run the statement again |

## In the source

| What | Where |
|---|---|
| Events, classes and export names | [`crates/engram-audit/src/record.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-audit/src/record.rs): `AuditEvent`, `EventClass`, `Dropped` |
| The subject table and its bounds | [`crates/engram-audit/src/subjects.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-audit/src/subjects.rs): `PARTY_GROUPS`, `GROUP_LOGIN_PARTIES`, `REALM_LOGIN_PARTIES` |
| Sharing the queue, counting repeats, erasure | [`crates/engram-server/src/audit.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/audit.rs): `Shares`, `SPARE_PLACES`, `GROUP_ROOM_FLOOR`, `REPEATS_TRACKED` |
| Withheld replies | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `AUDIT_HOLD_WAIT` |
