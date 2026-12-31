# Accounts and roles

An identity does what its roles allow. This page covers the built-in roles, declaring
roles of your own, giving them to identities, binding single sign-on organisations,
reviewing who holds what, and ending a session. What a role may *do* to data is under
[Grants and denies](./administration-grants.md).

## The common case

A tenant's administrator declares a role, grants it something, and gives it to a person.
A second statement reviews the result:

```cypher
CREATE ROLE analysts FOR REALM 7
GRANT READ ON REALM 7 TO analysts
GRANT ROLE analysts TO USER 'alice@example.com' ISSUER 'https://idp.example.com'
SHOW PRIVILEGES FOR ROLE analysts
```

## Accounts

An account is not made by a statement. Local accounts and certificate identities are declared
in the [configuration file](../reference/configuration-auth.md#authlocal--local-accounts), and people
come from a [single sign-on issuer](../reference/configuration-oidc.md#oidcissuer--single-sign-on).

A statement names an identity by its subject and the issuer that vouches for it:

| `ISSUER` | the identity is |
|---|---|
| `'local'`, or left out | a local account |
| `'cert'` | a certificate binding, by its `subject` |
| `'https://…'` | a token's `sub`, from that issuer |

The name is not checked against anything, so a binding can be made before the identity first logs on.

## The built-in roles

Administration is split into six roles. Each holds one duty, and **none reads tenant data**.

| role | may |
|---|---|
| `server_admin` | declare and list namespaces; back up the store; trace its own statements; call the procedures that act on the whole store: `engram.checkpoint`, and `engram.snapshot.list`, `.pin` and `.release`, which need a session bound to a graph |
| `security_admin` | roles, role bindings, grants on the server and reads of shared namespaces; organisations; `REVOKE SESSIONS`; `SHOW PRIVILEGES` everywhere; `AUDIT READS` on and off; legal holds; erasing a subject from the audit trail |
| `key_admin` | rotate and destroy tenant keys, drop a namespace or a realm, bind a realm to its tenant's own key, and manage any graph's column keys |
| `tenant_admin:r` | roles, grants and role bindings within realm `r`; the column keys and encrypted properties of its graphs; [`engram.identity.adopt`](./imported-identity.md) |
| `auditor` | list roles, privileges, requests, namespaces, encrypted properties and legal holds, everywhere. It changes nothing |
| `follower:r` | replay an application's committed writes into realm `r` exactly once: name a replay's position on `BEGIN` (`engram.follower`) and call the `engram.follower.*` procedures. The replay's statements are held to the session's other roles |

These rules hold between them:

- **A built-in role is held by a binding, an account, a certificate or a token.** No grant confers one, and
  no role can be declared with its name. A name beginning `tenant_admin` or `follower:` is reserved.
- **`follower:r` is conferred only by a local account, a certificate or a token's role key.** `GRANT
  ROLE` of it is refused, and a binding of it is never honoured: a session that held it could mark a write
  applied without applying it.
- **A tenant's data is granted by that tenant's administrator, and nobody else.** A security administrator that
  could grant a realm's data could give itself read access to every tenant.
- **An administrator of the server reads no tenant's data.** A session holding `server_admin`,
  `security_admin`, `key_admin` or `auditor` takes no grant of tenant data from any other role it holds,
  however it holds it. Denies still apply to it, and so do grants on the server and a read of a
  [shared namespace](./shared-namespaces.md). A person who needs both duties uses two identities.
- **Nobody grants a role to themselves.** `GRANT ROLE` naming the session's own subject is refused under any
  issuer. A second administrator grants it.
- **There is no emergency read-anything role.** The emergency path is a
  [time-boxed grant](./administration-grants.md#time-boxed-grants) from the tenant's administrator.
- **A backup is the one way an administrator handles tenant data.** A store sealed at rest is copied sealed,
  without its keys. One that is not is copied in the clear.

## Roles

```cypher
CREATE ROLE name [IF NOT EXISTS] [FOR REALM r]
DROP ROLE name [IF EXISTS] [FOR REALM r]
SHOW ROLES
```

**Needs** `security_admin`, or `tenant_admin:r` for a role `FOR REALM r`.

A role `FOR REALM r` exists only within that tenant: an identity outside the realm gains nothing by holding
it. A role without `FOR REALM` is the whole server's. Dropping a role drops its grants and bindings with it.
A name is at most 256 bytes.

**Quote a name that holds a colon** with backquotes, as any name that is not one word:
`` `tenant_admin:7` ``, `` `reader:7` ``. Unquoted, the statement is a syntax error.

**A role's name is its realm's.** Two realms can each declare `reader`, and they are two roles. Neither
tenant can take the other's name, bind or drop the other's role, or learn that it exists. The server's own
role and a realm's cannot share a name. When a session administers roles of one name in more than one realm,
the statement says which with `FOR REALM r`, and is refused without it.

**A role that the configuration file declares has what the file gives it.** If a role of that name was also made by statement,
that one's grants and bindings are void while the file has the name, and a `DENY` to it falls on the file's role. Every start
says so. Rename the one in the file, or `DROP ROLE` the other. `SHOW PRIVILEGES` marks the void grants.

A role made with `CREATE ROLE` begins with no grants and no bindings, whatever was stored under its name. A `DENY` stored under
it stays.

`SHOW ROLES` returns `role`, `realm` (null for the server's) and `builtin`. A tenant administrator sees its
own realm's roles and the four built-in roles of the server.

**Refused**, among others: a role that exists already, or does not (unless `IF NOT EXISTS` or `IF EXISTS`),
one the configuration file declares, and a role for a realm whose keys were destroyed. A session is refused
for want of a right before the role is looked up, so another realm's role is answered as no role at all.

## Role bindings

```cypher
GRANT  ROLE role [FOR REALM r] TO   USER 'subject' [ISSUER 'issuer']
REVOKE ROLE role [FOR REALM r] FROM USER 'subject' [ISSUER 'issuer']
```

**Needs** `security_admin`, or `tenant_admin:r` for a role of realm `r` and for `tenant_admin:r` itself.

```cypher
GRANT ROLE key_admin TO USER 'bob' ISSUER 'cert'
GRANT ROLE `tenant_admin:7` TO USER 'carol'
```

A binding counts only for an identity that belongs to the role's realm. The change reaches the identity's
open sessions at their next statement.

**Refused**, among others: the session's own subject; a subject or issuer over 256 bytes, since a cut name
would be another identity's (`REVOKE ROLE` takes back one of any length); a binding the configuration file
declares; and a new identity past the tenant's
[audit subject limit](../reference/configuration-audit.md#audit).

## Organisations

```cypher
BIND ORG 'org-id' ISSUER 'issuer' TO REALM r
UNBIND ORG 'org-id' [ISSUER 'issuer']
```

**Needs** `security_admin`. `BIND ORG` waits for a [second approval](./administration-dual-control.md).

This decides which realm an identity provider's organisation belongs to. A token only names its organisation:
until it is bound, its tokens log on to nothing.

```cypher
BIND ORG '298765432109876543' ISSUER 'https://idp.example.com' TO REALM 7
```

Once bound, a role key in the organisation's tokens becomes that realm's role: `reader` from an organisation
bound to realm 7 is the role `reader:7` of realm 7. That realm's administrator declares it and grants to it:

```cypher
CREATE ROLE `reader:7` FOR REALM 7
GRANT READ ON REALM 7 TO `reader:7`
```

`tenant_admin` becomes `tenant_admin:7`, which is built in. A **server role** counts only from an organisation listed in
[`admin_orgs`](../reference/configuration-oidc.md#oidcissuer--single-sign-on).

**Unbinding** runs at once when it only takes access away. A session keeps the organisation its token named,
so unbinding or rebinding it ends its members' open sessions in the old realm at their next statement, and
an open transaction's `COMMIT` publishes nothing.

**Name the issuer.** `BIND ORG` without `ISSUER` is refused: a binding for every issuer would let any of them
put members of its own in the realm. A catalogue from an earlier release may still hold one. It holds for every
configured issuer that has no binding of its own, and each boot reports it as a
[weakened default](../reference/configuration.md#weakened-defaults). To clear it, bind the organisation for its
issuer, then run `UNBIND ORG` without `ISSUER`. Taking away an issuer's own binding while such a one puts the
organisation in another realm *moves* its members, so that too waits for a second approval.

## Access reviews

```cypher
SHOW PRIVILEGES
SHOW PRIVILEGES ON GRAPH 7/1 PROPERTIES salary
SHOW PRIVILEGES FOR ROLE analysts
SHOW PRIVILEGES FOR USER 'alice' ISSUER 'https://idp.example.com'
```

**Needs** `security_admin` or `auditor` for everything, or `tenant_admin:r` for its realm's grants alone.

| form | lists |
|---|---|
| `ON resource` | every grant that covers the resource or lies inside it: "who can read this" |
| `FOR ROLE r` | that role's grants |
| `FOR USER 'u'` | what a binding, a local account or a certificate gives that identity. What a token's role keys would confer is not known until it logs on |

Each row is one grant:

| column | is |
|---|---|
| `role`, `access`, `action`, `resource` | the grant; `access` is `GRANTED` or `DENIED` |
| `valid_until` | when it stops, or null |
| `granted_by` | who made it; `configuration` for the file's |
| `subjects` | the identities bound to its role, as `issuer/subject` |
| `enforcement` | `enforced`, or `not enforced` for a stored grant of a kind the server does not enforce |
| `condition` | its condition, or null |
| `conferred_by` | what else confers its role |

`conferred_by` matters under single sign-on, where most roles come from tokens rather than bindings:

| entry | means |
|---|---|
| `account local/alice` | a local account in the configuration file holds the role by name |
| `certificate cert/svc` | a certificate binding in the file holds it |
| `token ISSUER organisation ORG role key reader` | a token from `ISSUER` for organisation `ORG` carrying the role key `reader` holds it |

For a grant of one realm's data to a role of the whole server, the review names only the identities and
organisations that can belong to that realm, since the grant reaches no one else.

## Sessions

```cypher
REVOKE SESSIONS FOR USER 'mallory' [ISSUER 'issuer']
```

**Needs** `security_admin`.

Every session of that identity that authenticated before the statement is stopped: a running statement is
cancelled and the next is refused. A login afterwards is not. This is the fast path for a compromised account,
since a token is otherwise honoured until it expires.

For a token, "authenticated" means when the provider **issued** it. A stolen token issued before the revocation
is refused even when it is first presented afterwards. A token without an `iat` claim is refused for as long as
its identity has any session revocation, so set your provider to include `iat`.

`REVOKE SESSIONS` does not stop the identity from logging on again. For that, also take away its roles, remove
its account from the file, or disable it at the provider. The audit record says that sessions were revoked and
by whom, but not whose.

## In the source

| What | Where |
|---|---|
| The built-in roles and their rights | [`crates/engram-authz/src/model.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/src/model.rs): `BuiltinRole::rights`, `AdminRight` |
| Roles, bindings, organisations, separation of duties | [`crates/engram-authz/src/policy.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/src/policy.rs): `PolicySnapshot`, `SessionPolicy::compile` |
| The statements | [`crates/engram-server/src/admin.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/admin.rs): `create_role`, `bind_role`, `bind_org`, `show_privileges`, `revoke_sessions` |
| Role keys in tokens | [`crates/engram-oidc/src/claims.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-oidc/src/claims.rs) |
| Tests | [`administration_over_the_wire.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/administration_over_the_wire.rs), [`single_sign_on.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/single_sign_on.rs) |
