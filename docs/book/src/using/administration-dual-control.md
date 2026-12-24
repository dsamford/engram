# Dual control and approvals

Some statements cannot be undone, or open a tenant to a whole organisation. Each of these returns a *request* instead of acting, and runs only when
a **second** administrator approves it. This page says which statements they are, how to approve one, what happens when an approved operation fails,
and how to change who holds a realm's keys.

## The common case

One key administrator asks:

```cypher
DESTROY KEYS FOR REALM 7
```

| request | status | expires_at |
|---|---|---|
| `r-5c1a9e0b72d4` | `pending` | `2030-01-02T14:03:11Z` |

A second one looks at what is waiting, and approves it:

```cypher
SHOW REQUESTS
APPROVE REQUEST 'r-5c1a9e0b72d4'
```

| request | status |
|---|---|
| `r-5c1a9e0b72d4` | `executed` |

## Which statements wait

| statement | approved by a second principal holding |
|---|---|
| `DESTROY KEYS`, `DROP NAMESPACE`, `DROP REALM` | `key_admin` |
| `UNBIND REALM … KEYS`, and a `BIND REALM … KEYS` that moves a realm from one of its tenant's keys to another | `key_admin` |
| `BIND ORG`, and an `UNBIND ORG` that moves an organisation to another realm | `security_admin` |
| `ALTER PROPERTY … NO AUDIT READS` | `security_admin` |
| `RELEASE LEGAL HOLD`, `ERASE SUBJECT` | `security_admin` |
| `DROP COLUMN KEY … CASCADE`, `ALTER PROPERTY … DECRYPT FORCE`, `ROTATE COLUMN KEY … RESEAL` | `tenant_admin:r` or `key_admin` |

Everything else runs at once.

## The statements

```cypher
APPROVE REQUEST 'id'
SHOW REQUESTS
```

**`APPROVE REQUEST` needs** the right in the table above, and a different subject from the requester's, under any issuer.

**`SHOW REQUESTS` needs** `key_admin`, `security_admin` or `auditor`. It returns `id`, `operation` in the words of the statement that asked,
`requested_by`, `requested_at` and `expires_at`. A tenant administrator may approve a column request but cannot list requests, so give them the id.

**The rules:**

- A request waits 24 hours (`request_window_hours`), then lapses. A lapsed one is no longer listed.
- One operation has one request at a time. Asking again while it is pending is refused, naming it.
- A request runs once. Two approvals arriving together run it once, and the other is told it is no longer pending.
- Approvals run one at a time in each realm, so one waiting on a tenant's key manager holds up no other tenant's.
- There is no statement to withdraw a request. Let it lapse. A statement that makes anew what a request would take away withdraws it, on the record:
  `CREATE COLUMN KEY` a `DROP COLUMN KEY` of that name, an `ENCRYPT` a `DECRYPT FORCE` of that property, and `SET LEGAL HOLD` a release of that realm.

**The comparison is by subject**, ignoring the case of ASCII letters. One person holding two identities with *different* subjects, such as a local account and a single sign-on login,
counts as two. Give each administrator one administrative identity.

**`dual_control = false`** under [`[auth]`](../reference/configuration-auth.md#auth) lets each run on one administrator's word. It is a weakened default,
reported at every boot, and the production profile refuses it.

## When an approved operation fails

Each operation has a step that cannot be taken back. What happens to the request depends on which side of it the failure fell.

```mermaid
flowchart TD
    a["APPROVE REQUEST"] --> b{"Failed?"}
    b -->|no| c["Executed: request gone"]
    b -->|yes| d{"After the step that cannot be undone?"}
    d -->|no| e["Nothing changed: request stays pending"]
    d -->|yes| f["In place, or finished by the next start: request settled"]
```

- **Before the step**, nothing changed. Put the cause right and approve it again.
- **After it** (keys destroyed, a property recorded `DECRYPTING`, a reseal recorded), the change is in place, or the next start finishes it. The error
  names the request and says it is settled, and `SHOW REQUESTS` no longer lists it.

**Approving again is safe**, except for an erasure whose records
[have rotated away](./administration-legal-holds.md#when-an-erasure-is-not-confirmed). Three cases stay pending after their step, and approving them again finishes the work or settles the request, and
destroys nothing twice:

| stays pending | approve again to |
|---|---|
| a `DROP REALM` that stopped after its keys were destroyed | delete the rest of the realm |
| an `ERASE SUBJECT` the trail did not confirm | [settle it, or erase what is left](./administration-legal-holds.md#when-an-erasure-is-not-confirmed) |
| any request whose settlement the audit trail did not take, or whose row could not then be deleted; the error says so | settle it where its effect is in place, or finish the work |

A request filed again to finish what a settled one began, such as `DECRYPT FORCE` on a property left `DECRYPTING`, stays pending until its approval
succeeds.

If an operation ran and its request could not then be deleted, the error says the operation was carried out. Approving it again, before or after a
restart, deletes it and runs nothing. So does the next request anyone makes, until a restart.

## Changing who holds a realm's keys

A tenant can hold the key that wraps its realm's keys, and take its realm offline by revoking it. What that means, and how to declare the key, is in
[Let a tenant hold its own key](./encryption-openbao.md#let-a-tenant-hold-its-own-key). This section is about the change itself.

```cypher
BIND REALM r KEYS TO 'name'
UNBIND REALM r KEYS
```

**Needs** `key_admin`, and the customer's key to answer while the change runs.

| change | second approval |
|---|---|
| from the server's own keys to the tenant's key | no: it takes no key's hold away |
| from one of the tenant's keys to another | yes |
| back to the server's own keys (`UNBIND`) | yes |
| from the server's own keys, while an earlier failed change left a key of the realm under *another* of its tenant's keys | yes |

**One change at a time.** While a request to change a realm's keys is pending, another change of them is refused, naming it. So a `BIND` that would
otherwise run at once waits too. A `BIND` that finds another one put the realm on a different customer-held key meanwhile is refused, naming that key:
ask again, and it is a request. While a change waits on the customer's key, only other changes, new keys and approvals of that realm wait with it.

**Refused**, naming the key: one not declared under [`[[keys.tenant]]`](../reference/configuration-keys.md#keystenant--customer-held-keys), or declared for
another realm, which would give that tenant power over this one; and any change of a realm whose current key the configuration no longer declares, until
it is declared again. A change refused is not on the audit trail as a change of the realm's keys.

### When a change fails part way

The change rewraps every key of the realm, its current generation last. If the customer's key manager stops or the key table cannot be written, the keys
already moved are moved back, the current generation first. The error says which of these you are in:

| what the error says | the realm | what to do |
|---|---|---|
| the change failed | is on the key it was on, a restart included | put the cause right, and run or approve it again |
| a key could not be moved back | is served on the key it was on, with one or more keys still wrapped by the other. They still open | run the change again, or the change back |
| the realm is refused until the change is run again | is **refused**, as its keys being unavailable: every key is on the key the change was moving to, and the realm is still bound to the other | run the change again to finish it, or the change back to undo it |

**The change back** is a `BIND` to the key the realm is still bound to, or an `UNBIND` for a realm on the server's own keys. It moves every key of the
realm that is not under that key. When there is none, the `BIND` answers done, and the `UNBIND` is refused as the realm being bound to no customer-held key.

- Under dual control the change back waits for a second key administrator. In the *refused* case, asking for it withdraws the failed change's request, on
  the record. In the *could not be moved back* case it is refused while that request is pending: approve that request again, or let it lapse.
- Without dual control, running the failed change again withdraws its request too.
- Every start names in its log each realm with a key off its binding, where that key is, and the change that moves it back.

**What it means for revocation.** After a failed `UNBIND` that left a key under the server's own keys, revoking the server's access still takes the realm
offline, because a statement is served only while the customer's key unwraps the realm's current generation. In the *refused* case it would not, which is
why the realm is refused. **A restart before you repair a refused realm binds it to the key the change was moving it to, and serves it there**: after an
`UNBIND`, the server's own keys, which the tenant's revocation does not reach.

## On the record

A request, its approval and its outcome are each `privileged` records on the [audit trail](./security-audit.md), under the realm the statement or
the request names, naming the operation in the words `SHOW REQUESTS` uses. An erasure's name no subject.

| `op` | is |
|---|---|
| `request DESTROY KEYS`, and so on | the request |
| `approve DESTROY KEYS`, and so on | the approval, on disk before the operation runs |
| `approved, failed` | settled by a failure after the irreversible step, with the status code. The error's text goes to the approver alone |
| `approved, executed` | the operation ran, and the request could not then be deleted |
| `approved, carried out already` | approved again, with its effect in place |
| `withdraw …`, and `withdraw … KEYS, failed` | a request withdrawn by another statement, or a withdrawal of a key change that was not made: the request stays listed |

## In the source

| What | Where |
|---|---|
| The operations that wait, who approves each, and who may not | [`crates/engram-authz/src/catalogue.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/src/catalogue.rs): `RequestOp::rights`, `PendingRequest::check_approver` |
| Requests, approvals, settlement | [`crates/engram-server/src/admin.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/admin.rs): `request`, `approve`, `past_its_irreversible_step`, `in_place` |
| Changes of a realm's keys | the same file: `bind_keys`, `unbind_keys`, `refused_until_run_again` |
| Tests | [`administration_over_the_wire.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/administration_over_the_wire.rs), [`administration_across_a_restart.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/administration_across_a_restart.rs) |
