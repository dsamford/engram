# Administration

Roles, grants, tenants, keys, legal holds and approvals are managed with
**administrative statements**, sent over Bolt like any other statement. This page
says who may run them, how a new server gets its first administrator, and where each
statement is described.

What a statement changes is kept in a catalogue inside the store, sealed at rest, and
applied on top of what the [configuration file](../reference/configuration-auth.md#auth)
declares. A change to roles, grants, bindings or sessions reaches every session at its
next statement. See
[When a change reaches a session](./security-access.md#when-a-change-reaches-a-session).

```cypher
CREATE ROLE analysts FOR REALM 7
GRANT READ ON REALM 7 TO analysts
GRANT ROLE analysts TO USER 'alice@example.com' ISSUER 'https://idp.example.com'
SHOW PRIVILEGES ON GRAPH 7/1
```

A tenant is a *realm*, named by a number. `7/1` is namespace 1, one graph, of realm 7.

## Who may run them

```mermaid
flowchart TD
    s["Administrative statement"] --> a{"Session authenticated?"}
    a -->|no| r["Refused"]
    a -->|yes| t{"Outside an explicit transaction?"}
    t -->|no| r
    t -->|yes| l{"Over TLS, or in-process?"}
    l -->|no| r
    l -->|yes| u{"Stepped up?"}
    u -->|no| r
    u -->|yes| h{"Holds the right?"}
    h -->|no| r
    h -->|yes| d{"Irreversible, or opens a realm?"}
    d -->|yes| q["Request, for a second administrator"]
    d -->|no| x["Recorded, then run"]
```

The session must:

- **Have authenticated.** With authentication off, every one is refused.
- **Run it on its own.** Administrative statements are not transactional.
- **Be over TLS.** Plaintext from loopback administers only under
  [`profile = "development"`](../reference/configuration-profiles.md#profile), because a proxy
  on the same host gives remote traffic a loopback address. A program's own
  [in-process sessions](../embedding/rust.md) cross no socket and need no TLS. A client
  the program relays (`authenticate_from`) does.
- **Have stepped up.** Holding the role is not enough. The login must have used a
  client certificate from [`admin_client_ca`](../reference/configuration-tls.md#tls) under
  a binding with
  [`strong = true`](../reference/configuration-auth.md#authcertificate--certificate-identities),
  or a [single sign-on](../reference/configuration-oidc.md#oidcissuer--single-sign-on) token
  whose login used a second factor or a passkey. A password is not a step-up, and
  neither is a machine user's token, which records no login method.
  `admin_step_up = false` under `[auth]` turns this off, and is a weakened default. It
  does not open a `strong` binding to another authority.
- **Hold the right**, through a [built-in role](./administration-roles.md#the-built-in-roles).

A statement is recognised only at the start of a statement, never inside a subquery or a
`UNION`. Its words are not reserved: a property named `role` means what it always did.
Send one statement at a time.

**Timeouts.** An administrative statement runs under the
[statement timeout](../reference/configuration-limits.md#limits), and a `RESET`, a disconnect or an
expired credential stops it. One that rewrites a graph's values stops between two batches:
what it committed stands, and the failure says what is left, which running it again or the
next start finishes.

## The first administrator

A new server has no administrator and no default credential. There are two ways to make the
first one.

**Name it in the configuration file.** This is the path for automated deployments. Give
`security_admin` to a local account, a certificate or an `[[auth.bind]]` entry, or list
`admin_orgs` under a
[single sign-on issuer](../reference/configuration-oidc.md#oidcissuer--single-sign-on). A server
configured with any of them mints no token.

**Use the bootstrap token.** When no identity anywhere holds `security_admin`, the server
writes a one-shot token to a file at boot and logs only the file's path:

```text
[engram] no security administrator exists, so a one-shot bootstrap token was minted and written to /etc/engram/engram.bootstrap-token, readable by its owner only. …
```

1. From the server's own machine, connect **over TLS** with the `basic` scheme, principal
   `bootstrap`, and the file's contents as the password. The file has no line ending to strip.
2. Give the role to a real identity that can step up:

   ```cypher
   GRANT ROLE security_admin TO USER 'alice' ISSUER 'cert'
   ```

3. Delete the file, and log on as that identity.

Make the `GRANT ROLE` the first statement you send. A driver may drop its connection after a
refused statement, and the spent token opens no other. A restart then mints a new one.

The token opens one session. That session holds `security_admin` and nothing else, needs no
step-up, administers over loopback only, and ends 15 minutes after the token was made
(`bootstrap_minutes`; `0` mints none). A wrong token does not use it up, and neither does an
attempt from another machine or over plaintext, which is refused unchecked and recorded.
Plaintext is accepted only under `profile = "development"`.

**Where the file is.** Beside the configuration file and named after it: `engram.toml` gives
`engram.bootstrap-token`. Where that directory is read-only, name another file with
[`bootstrap_token_file`](../reference/configuration-auth.md#auth). A database a program opens with no
file puts it at `DIR.keys/bootstrap-token` beside its data directory. A server binary started
with no configuration file has no `[tls]` to take a token over, so it mints none and says so:

```text
[engram-server] no bootstrap token was minted: this server runs with no configuration file, so it has no [tls], and it refuses a bootstrap token over plaintext — bootstrapping needs a configuration file with [tls]. …
```

**Restarts.** While there is still no security administrator, a restart mints a new token and
replaces the file. A boot that mints none removes a token an earlier boot left. Only a file that
holds a token is replaced or removed: with anything else at that path, the boot leaves it and arms
no token. A server that cannot write the file says why and mints none.

## A tour of the statements

"Second approval" means the statement returns a request that
[a second administrator approves](./administration-dual-control.md).

| statement | needs | second approval | described in |
|---|---|---|---|
| `CREATE ROLE`, `DROP ROLE` | `security_admin`, or `tenant_admin:r` for realm `r` | no | [Accounts and roles](./administration-roles.md#roles) |
| `GRANT ROLE`, `REVOKE ROLE` | the same | no | [Accounts and roles](./administration-roles.md#role-bindings) |
| `SHOW ROLES`, `SHOW PRIVILEGES` | `security_admin`, `auditor`; `tenant_admin:r` for its realm | no | [Accounts and roles](./administration-roles.md#access-reviews) |
| `REVOKE SESSIONS` | `security_admin` | no | [Accounts and roles](./administration-roles.md#sessions) |
| `BIND ORG` | `security_admin` | yes | [Accounts and roles](./administration-roles.md#organisations) |
| `UNBIND ORG` | `security_admin` | only when it moves the organisation to another realm | [Accounts and roles](./administration-roles.md#organisations) |
| `GRANT`, `DENY`, `REVOKE` on tenant data | that tenant's `tenant_admin:r` | no | [Grants and denies](./administration-grants.md) |
| `GRANT`, `DENY`, `REVOKE` on the server, a procedure, or a read of a shared namespace, to a role of the whole server | `security_admin` | no | [Grants and denies](./administration-grants.md) |
| `CREATE NAMESPACE` | `server_admin` | no | [Tenants and namespaces](./administration-tenants.md#declaring-a-namespace) |
| `SHOW NAMESPACES` | `server_admin`, `security_admin`, `auditor` | no | [Tenants and namespaces](./administration-tenants.md#declaring-a-namespace) |
| `DROP NAMESPACE`, `DROP REALM`, `DESTROY KEYS` | `key_admin` | yes | [Tenants and namespaces](./administration-tenants.md#destroying-a-tenant-or-a-namespace) |
| `BACKUP STORE`, `SHOW BACKUP` | `server_admin` | no | [Tenants and namespaces](./administration-tenants.md#backups) |
| `SHOW TRANSACTIONS`, `TERMINATE TRANSACTIONS` | nobody for one's own; `tenant_admin:r` for its realm; `server_admin` for all | no | [Running transactions](./administration-tenants.md#running-transactions) |
| `SET LEGAL HOLD` | `security_admin` | no | [Legal holds and erasure](./administration-legal-holds.md) |
| `RELEASE LEGAL HOLD`, `ERASE SUBJECT` | `security_admin` | yes | [Legal holds and erasure](./administration-legal-holds.md) |
| `SHOW LEGAL HOLDS` | `security_admin`, `auditor` | no | [Legal holds and erasure](./administration-legal-holds.md) |
| `APPROVE REQUEST` | the right the request needs | — | [Dual control](./administration-dual-control.md) |
| `SHOW REQUESTS` | `key_admin`, `security_admin`, `auditor` | no | [Dual control](./administration-dual-control.md) |
| `ROTATE KEYS` | `key_admin` | no | [Rotate the keys](./encryption-keys.md#rotate-the-keys) |
| `BIND REALM … KEYS` | `key_admin` | only when it moves a realm off another of its tenant's keys | [Dual control](./administration-dual-control.md#changing-who-holds-a-realms-keys) |
| `UNBIND REALM … KEYS` | `key_admin` | yes | [Dual control](./administration-dual-control.md#changing-who-holds-a-realms-keys) |
| `CREATE COLUMN KEY`, `ROTATE COLUMN KEY`, `ALTER PROPERTY … ENCRYPT` | `tenant_admin:r`, `key_admin` | no | [Column keys](./encryption-column-keys.md), [Column encryption](./encryption-columns.md) |
| `DROP COLUMN KEY … CASCADE`, `ALTER PROPERTY … DECRYPT FORCE`, `ROTATE COLUMN KEY … RESEAL` | `tenant_admin:r`, `key_admin` | yes | [Column keys](./encryption-column-keys.md) |
| `ALTER PROPERTY … AUDIT READS` | `tenant_admin:r`, `security_admin` | no | [Reads on the record](./encryption-columns.md#reads-on-the-record) |
| `ALTER PROPERTY … NO AUDIT READS` | `security_admin` | yes | [Reads on the record](./encryption-columns.md#reads-on-the-record) |
| `SHOW ENCRYPTED PROPERTIES` | `tenant_admin:r` for its realm; `security_admin`, `key_admin`, `auditor` | no | [See what is encrypted](./encryption-columns.md#see-what-is-encrypted) |

## What a statement cannot change

What the configuration file declares, only the file changes. Dropping a role, revoking a grant or
removing a binding that the file declares is refused by name, because the next boot would bring it
back. Local accounts and certificate identities are declared only in the file.

## On the record

Every administrative statement is on the [audit trail](./security-audit.md), refused or not, under
the realm it names. A change runs only once its record is on disk, and a listing's record is on disk
before its rows are sent. When a statement's record was written and its write to the catalogue then
failed, a second record, `change not made`, names the statement and the failure's status code.

## Errors

| code | when |
|---|---|
| `Neo.ClientError.Security.Forbidden` | the session may not run it: no right, no step-up, or not over TLS |
| `Neo.ClientError.Transaction.ForbiddenDueToTransactionType` | inside an explicit transaction |
| `Neo.ClientError.Statement.SemanticError` | permitted, but it cannot be done: the role exists, the grant is the file's, the timestamp is past |
| `Neo.ClientError.Statement.SyntaxError` | not a statement; the message says what was expected |
| `Neo.TransientError.General.AuditUnavailable` | the audit trail cannot take the record, or could not get it onto disk within two seconds, so nothing was changed; retry. An [erasure](./administration-legal-holds.md#when-an-erasure-is-not-confirmed) is the exception |
| `Neo.TransientError.General.DatabaseUnavailable` | a statement in a realm whose customer-held key, or OpenBao, is not answering; or a `BACKUP STORE` while another backup runs |

## In the source

| What | Where |
|---|---|
| The grammar | [`crates/engram-cypher/src/admin.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/admin.rs): `AdminCmd` |
| What a session must be before one runs | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs): `run_admin` |
| What each statement does | [`crates/engram-server/src/admin.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/admin.rs): `Administration`; column statements in [`admin/columns.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/admin/columns.rs) |
| The bootstrap token | [`crates/engram-server/src/auth.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/auth.rs): `bootstrap`; [`crates/engram-authz/src/authn.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/src/authn.rs): `BootstrapAuthenticator` |
| What is stored | [`crates/engram-authz/src/catalogue.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/src/catalogue.rs): `CatalogueRow`, `RequestOp` |
| Tests | [`administration_over_the_wire.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/administration_over_the_wire.rs), [`administration_across_a_restart.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/administration_across_a_restart.rs) |
