# Legal holds and erasure

Two statements change what the [audit trail](./security-audit.md) keeps about people. A **legal hold** keeps a tenant's audit
records past their retention, for a legal claim. An **erasure** unlinks one person, or one client address, from the records, for a
request such as GDPR Article 17. A hold wins: while it stands, a subject its records name cannot be erased.

Both are a security administrator's, and a server that keeps no audit trail refuses both by name.

## Legal holds

```cypher
SET LEGAL HOLD ON REALM r
RELEASE LEGAL HOLD ON REALM r
SHOW LEGAL HOLDS
```

**Needs** `security_admin`. `SHOW LEGAL HOLDS` is also the auditor's. `RELEASE LEGAL HOLD` waits for a
[second approval](./administration-dual-control.md).

```cypher
SET LEGAL HOLD ON REALM 7
SHOW LEGAL HOLDS
```

| realm | held_since | release_request |
|---|---|---|
| `7` | `2030-01-01T09:12:44Z` | null |

The trail drops records past their retention when it rotates, every hour unless
[`rotation_interval_secs`](../reference/configuration-audit.md#audit) says otherwise, oldest first. Under a hold, each rotation stops at the
realm's oldest record. **That record and every record after it are kept, whichever realm they belong to.** The server files its own
records under realm 0, so a hold on realm 0 keeps the whole trail.

**`SET LEGAL HOLD` runs at once.** The security catalogue keeps the hold, so it stands across a restart. Set again on a realm already
held, it keeps the first date and withdraws any release waiting for approval. If the trail does not confirm the hold within two seconds
the statement fails, saying so. The catalogue keeps the hold all the same: run it again to hand it to the trail, or let the next start
do it. Until then a rotation may drop records.

**`RELEASE LEGAL HOLD` is approved by a second security administrator**, because the next rotation drops what the hold kept, and
nothing brings that back. `release_request` names a release that is waiting. An approved release that the trail does not confirm has
happened: the trail keeps the records until it takes the release or the server next starts.

**Refused:** releasing a realm under no hold, and holding one of the server's own key realms, which file no records.

## Erasure

```cypher
ERASE SUBJECT 'alice@local'
ERASE SUBJECT 'alice@example.com' ISSUER 'https://idp.example.com'
ERASE SUBJECT '203.0.113.9@source'
```

**Needs** `security_admin`, and a [second](./administration-dual-control.md) one to approve, because nothing undoes it.

The trail never writes a subject into a record. A record names a random pseudonym, and the trail's subject table maps each one back.
`ERASE SUBJECT` deletes the subject's entries from that table **in every realm**, with those of the account that failed logins claimed under
its name. The records stay where they are, and the chain still verifies. No export written afterwards names the subject, not even one that
reads the chain from its start. The subject's next login is recorded under a fresh pseudonym, unlinked to the old one.

### Name the subject exactly

- The form is `'subject@issuer'`, split at the last `@`: `'alice@example.com@local'` is the local account `alice@example.com`.
- An issuer that holds an `@` is named with `ISSUER`, which takes the subject's string whole.
- **No issuer is assumed.** `ERASE SUBJECT 'alice'` is refused.
- A client address is erased as the address and `source`: `'203.0.113.9@source'` or `'2001:db8::7@source'`. An IPv4 address and its
  IPv4-mapped IPv6 form are one address. It is unlinked wherever a record named it.
- A subject or an issuer is at most 4,096 bytes. A failed login's claim keeps only the first 256 bytes of the name, so name it whole, or by
  its first 4,096 bytes when it is longer still.

An approval answers with `request`, `status` and `pseudonyms_erased`. **`0` means the trail holds no such subject**: check the spelling and the
case.

### What it does not reach

- **Lines already exported.** Set
  [`export_subjects = "pseudonymous"`](../reference/configuration-audit.md#audit) where the receiver is beyond an erasure's reach.
- **The subject's account, role bindings and session revocations.** They are the server's policy, not its record. Take a binding away with
  `REVOKE ROLE`, and an account out of the configuration file.
- **An older copy of the trail's directory.** An erasure assumes nobody puts one back.
- **The request itself, while it waits.** The security catalogue holds it, naming the subject, sealed at rest. `SHOW REQUESTS` shows it, so the
  approver knows whom it erases. The audit records of the request and the approval do not name the subject.

### Refused

- **Erasing yourself**, by asking or by approving, under any issuer.
- **Under a legal hold** that keeps records which may name the subject. The refusal names each held realm. Approving a request made before the hold
  is refused too, and the request stays pending: release the hold, then approve it before it expires, or ask again.

A held realm's records name the subject when the trail recorded it there: as a member of the realm, as a claim made in its name, or, for an address,
as a connection from it. A subject that acted where it is no member, such as a server administrator, is recorded under a pseudonym of the server's own
that any realm's records may carry, so **any** hold makes its erasure wait. A hold on a realm whose records do not name the subject holds nothing back.

### When an erasure is not confirmed

The trail confirms an erasure once the subject table on disk no longer holds the subject. When it cannot, the statement fails with
`Neo.TransientError.General.AuditUnavailable`, and the message says which case it is:

| the message says | the erasure | do |
|---|---|---|
| the trail refused it and erased nothing | is not made: the trail could not write its note, or its file refuses writes | put the disk right, then repeat |
| it was handed over and not confirmed in time | may be done, or may yet be | repeat |
| it was made and its records are not durable | may be done. The next start finishes it from whatever reached the disk | repeat once the trail takes records again |
| it is done, its records not yet attested | is done | repeat once the trail takes records, to have it confirmed |

To repeat, approve the request again, or, without dual control, run the statement again. **Repeating is safe.** The trail records which request each
approved erasure was made for, so approving again after a stop or a restart settles the request without erasing whatever the subject was recorded under
since.

**After a crash**, the next start finishes an erasure it finds begun, before it serves anything, and refuses to start if it cannot write the table. An
approved erasure is finished in full. One run at once, without dual control, is finished from whatever of its records reached the disk, so if none did,
the subject stays linked with nothing on the record. One that a legal hold keeps back by then is left pending.

Keep `privileged` records at least as long as a request can wait (`request_window_hours`). Otherwise a request approved again after that record rotated
away erases again. The production profile refuses such a configuration.

## In the source

| What | Where |
|---|---|
| The statements | [`crates/engram-server/src/admin.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/admin.rs): `set_legal_hold`, `release_legal_hold`, `erase_subject` |
| Pseudonyms and the subject table | [`crates/engram-audit/src/subjects.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-audit/src/subjects.rs) |
| Rotation, holds, and finishing an erasure at a start | [`crates/engram-audit/src/log.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-audit/src/log.rs), [`crates/engram-server/src/audit.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/audit.rs) |
| Tests | [`an_erasure_by_statement_pseudonymises_its_subject_and_the_chain_verifies.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/an_erasure_by_statement_pseudonymises_its_subject_and_the_chain_verifies.rs) |
