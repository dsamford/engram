# Authentication and grants

These sections decide who may log on and what they may do. This page covers
`[auth]`, its accounts, certificate identities, roles and grants, and
`[[namespace]]`. Bearer tokens have [a page of their own](./configuration-oidc.md).

A service that authenticates with a client certificate and may write one
tenant's graph:

```toml
[[auth.certificate]]
spiffe  = "spiffe://prod.example/ns/billing/sa/ingest"
subject = "billing-ingest"
realms  = [7]
roles   = ["editor"]

[[auth.role]]
name  = "editor"
realm = 7

[[auth.grant]]
role     = "editor"
action   = "read"
resource = "realm:7"

[[auth.grant]]
role     = "editor"
action   = "write"
resource = "realm:7"

[[namespace]]
realm     = 7
namespace = 1
```

## How a session authenticates

A Bolt `HELLO` binds nothing. The realm and namespace it names are a claim, and
`LOGON` binds them only if the identity it proves belongs to that realm and may
use that graph. Everything before `LOGON` succeeds is refused.

```mermaid
flowchart LR
  H["HELLO: names a graph"] --> L["LOGON: password, token or certificate"]
  L --> T{"throttled or locked?"}
  T -- yes --> R["refused, on the audit trail"]
  T -- no --> V{"credential verifies?"}
  V -- no --> R
  V -- yes --> B{"identity may use the graph?"}
  B -- no --> R
  B -- yes --> S["session bound to the graph"]
```

Before login, `HELLO`'s reply tells a client the server's name without its
version (`engram`), a random connection id, and the protocol version when it was
negotiated by manifest. `LOGON`'s reply adds the version (`engram/<version>`)
and, under `engram_serving`, the block-cache budget, the per-statement
parallelism and the worker count. These come in `HELLO`'s reply only with
`mode = "off"`, or on Bolt below 5.1, where `HELLO` carries the credentials.

## `[auth]`

| key | type | default | accepted values | effect |
|---|---|---|---|---|
| `mode` | string | `"required"` | `"required"`, `"off"` | `"off"` accepts every client unverified. A `LOGON` succeeds and its credential is ignored, no principal is bound, and administrative statements are refused. A **weakened default**, refused off loopback without `allow_off_loopback`, and always under `"production"` |
| `allow_off_loopback` | bool | `false` | | serve with `mode = "off"` on an address that is not loopback |
| `max_token_lifetime_secs` | seconds | `3600` | | a token valid for longer than this is refused. See [A token's lifetime](./configuration-oidc.md#a-tokens-lifetime-is-its-revocation-latency) |
| `login_deadline_secs` | seconds | `10` | `0` is taken as `1` | a connection that has not authenticated this long after connecting is closed |
| `unauthenticated_connections` | count | `64` | `0` is taken as `1` | connections not yet authenticated, in total. They count inside `--max-connections`, so a flood that never authenticates cannot take every slot. Also the most refused connections that may wait to be answered by name |
| `unauthenticated_per_source` | count | `8` | `0` is taken as `1` | the same for one source address. See [What counts as one source](#what-counts-as-one-source) |
| `lockout_failures` | count | `5` | `0` is taken as `1` | consecutive failures after which a local account locks. See [Lockout](#lockout) |
| `lockout_minutes` | minutes | `15` | | how long it stays locked. `0` never locks one, a **weakened default** |
| `admin_step_up` | bool | `true` | | [administrative statements](../using/administration.md) need a stepped-up principal: a certificate from `admin_client_ca` under a `strong` binding, or a token whose `amr` or `acr` counts as strong. `false` is a **weakened default** |
| `dual_control` | bool | `true` | | what cannot be undone waits for a second principal's approval. See [Dual control](#dual-control). `false` is a **weakened default**, refused under `"production"` |
| `request_window_hours` | hours | `24` | `0` is taken as `1` | how long a request waits for that approval. A window longer than the audit trail keeps its `privileged` records is a **weakened default**, refused under `"production"`: an approved `ERASE SUBJECT` could be approved again after a restart, and would erase again |
| `bootstrap_minutes` | minutes | `15` | | how long the [bootstrap token](../using/administration.md#the-first-administrator) lives when the server has no security administrator. `0` mints none, and a server started without `--config` mints none |
| `bootstrap_token_file` | path | beside this file | not empty | where the bootstrap token is written, for a configuration whose directory the server cannot write |

The bootstrap token is written to its file and never to the log. It is accepted
from loopback over TLS, or over plaintext under `profile = "development"`. A
directory the server makes to hold it is readable by its owner only. A boot that
mints no token removes one an earlier boot left. Only a file that holds a token
is replaced or removed: if anything else is there, the boot leaves it, arms no
token and says why.

### Dual control

With `dual_control = true` these wait for a second principal who holds the same
right ([who approves each](../using/administration-roles.md#the-built-in-roles)):

- `DESTROY KEYS`, `DROP NAMESPACE`, `DROP REALM`;
- `UNBIND REALM … KEYS`, and moving a realm from one of its tenant's keys to
  another;
- `BIND ORG`, and an `UNBIND ORG` that moves an organisation to another realm;
- `ALTER PROPERTY … NO AUDIT READS`, `ALTER PROPERTY … DECRYPT FORCE`;
- `DROP COLUMN KEY … CASCADE`, `ROTATE COLUMN KEY … RESEAL`;
- `RELEASE LEGAL HOLD`, `ERASE SUBJECT`.

### What counts as one source

A source is an IPv4 address, or an IPv6 /64. An IPv4 client is one address
however it is reported: as itself, as an IPv4-mapped IPv6 address, or in the
well-known translation prefix `64:ff9b::/96`. A translator with a prefix of its
own is not recognised, so all the IPv4 clients behind a /96 prefix count as one
/64.

Everyone behind one address shares its allowance: a NAT, a load balancer, a host
several tenants use, an IPv6 subnet. This has two effects to plan for:

- One client holding `unauthenticated_per_source` connections that never log on
  has every new connection from that address refused until
  `login_deadline_secs` closes them. Raise the setting for a fleet in one IPv6
  subnet.
- The same count, and never more than half the `--auth-queue` places, bounds the
  `LOGON`s from one source that may wait for an authentication thread. One past
  it is refused with `Neo.TransientError.Request.NoThreadsAvailable`, which
  drivers retry.

### Failed logins back off

Failed logins are throttled three ways: per claimed account wherever it is
claimed from, per account at each source, and per source, counting the accounts
it has failed against. The first three failures are free. The fourth waits 250 ms,
and each later one doubles the wait, up to five minutes. A source with no failure for five minutes after
its wait has passed starts afresh.

A throttled attempt is refused before its credential is looked at. Every failure
is on the audit trail. A wrong password, an unknown account and a locked one take
as long to refuse as each other, and are told the same thing:

```text
Neo.ClientError.Security.Unauthorized: authentication failed
```

A failure holds back only what it proves something about:

| credential | names the account | its failures hold it back |
|---|---|---|
| password | its account name | wherever the account is claimed from |
| token | its issuer and subject, read before it is verified. A token that lacks either names none | only at the source they came from |
| client certificate | its SPIFFE ID, else its subject, else its key | only at the source they came from |

An account that has logged on from a source is protected there:

- Failures that claim the account elsewhere never hold it back there. Its own
  failures there do and, once it has failed there, so does that source's
  backoff.
- A token whose signature does not verify proves nothing about its subject, so
  it does not hold that subject back at a source they have logged on from. It
  still counts against its source.
- A token whose signature verified and that was then refused is the subject's own
  failure: one for another audience, expired by more than `leeway_secs`,
  reported inactive, or naming a subject longer than 4,096 bytes.
- A token refused after it had verified counts against nobody: its sessions were
  revoked, its lifetime is over `max_token_lifetime_secs`, or it expired within
  `leeway_secs`.

Each account keeps the 16 sources it has logged on from most recently. They use
at most half the throttle's room for accounts at a source, and no flood of
failures pushes them out. A program's in-process sessions come from no address,
so one part of a program mistyping names never holds another part back, while
each account's own failures still do.

### Lockout

A local account locks after `lockout_failures` consecutive failures. At one of
the 16 sources it has logged on from most recently, only its failures there lock
it, so a stranger who knows its name cannot lock it out of those. A neighbour in
the same /64, or behind the same NAT, can.

The sources are kept in the data directory in `local-account-sources.json`,
readable by the server's owner only, and read back at the start. The file is
sealed under the server's own key wherever it keeps one. A copy in the clear
beside a server that keeps a key is removed unread, and its accounts learn their
sources again as they log on. A server with no data directory keeps them in
memory, so after a restart, until the account logs on, failures from anywhere
lock it everywhere ([Known limits](../known-limits.md)).

## `[[auth.local]]` — local accounts

For bootstrap and emergency administration, and for development. An application
should authenticate with a client certificate or a token, so that no password
exists for it.

| key | type | default | effect |
|---|---|---|---|
| `subject` | string | required | the account name a driver sends as its principal. `bootstrap` is reserved for the bootstrap token |
| `verifier` | reference | required | the account's argon2id verifier. `env:` is a **weakened default**, refused under `"production"`, because a verifier can be guessed against offline |
| `realms` | list of integers | `[]` | the tenants the account belongs to |
| `roles` | list of strings | `[]` | the roles it holds |

Make the verifier with `--hash-password`, which reads the password from standard
input:

```sh
engram-server --hash-password > /etc/engram/secrets/alice.phc
```

> **Warning: PowerShell.** Its `>` can write a byte-order mark or UTF-16. With a UTF-8
> byte-order mark the server starts, says nothing, and refuses every login of the
> account. With UTF-16 it refuses to start. Run the command from `cmd.exe`, or save the
> file as UTF-8 without a byte-order mark.

The verifier carries its own argon2id parameters. One weaker than the server's
own (19 MiB, two passes) is accepted and reported at every boot as a weakened
default.

## `[[auth.certificate]]` — certificate identities

A client certificate verified by [`[tls]`](./configuration-tls.md#tls) becomes an
identity when one of these matches it. The driver sends `LOGON` with no
credentials, or with the scheme `"none"`.

| key | type | default | effect |
|---|---|---|---|
| `spiffe`, `subject_dn`, `spki_sha256` | string | exactly one required | what is matched: the certificate's SPIFFE ID, its exact subject, or the SHA-256 of its public key as 64 hex digits |
| `subject` | string | required | the principal it becomes |
| `realms` | list of integers | `[]` | the tenants it belongs to |
| `roles` | list of strings | `[]` | the roles it holds |
| `strong` | bool | `false` | the binding steps its principal up, for administrators. It accepts only a certificate from [`admin_client_ca`](./configuration-tls.md#administrators-need-an-authority-of-their-own), and refuses the same identity from any other authority, whatever `admin_step_up` says. Refuses the boot when no `admin_client_ca` is configured |

## Roles and grants

| table | key | type | default | effect |
|---|---|---|---|---|
| `[[auth.role]]` | `name` | string | required | the role, 1 to 256 bytes. A built-in role's name is refused |
| | `realm` | integer | none | confines the role to one tenant |
| `[[auth.grant]]` | `role` | string | required | the role granted to |
| | `effect` | string | `"allow"` | `"allow"` or `"deny"` |
| | `action` | string | required | see the matrix below |
| | `resource` | string | required | `server`, `realm:R`, `namespace:R/N`, `label:R/N/Label`, `reltype:R/N/TYPE`, `property:R/N/name` or `procedure:NAME` |
| | `valid_until_ms` | integer | none | milliseconds since the epoch, after which the grant stops working. Checked at every statement |
| `[[auth.bind]]` | `issuer` | string | required | the identity's issuer: `local` for local accounts, `cert` for certificates, else the token's issuer |
| | `subject` | string | required | the identity |
| | `role` | string | required | the role it is given |

**Absence is denial, and a deny beats an allow.** Each statement is authorized by
what it does, against the graph its session is bound to:

| a statement that | needs |
|---|---|
| reads | `read` |
| writes | `write` |
| deletes | `delete`, which `write` on the graph gives unless `delete` is denied |
| changes the schema | `schema_write` |
| calls a procedure | what the procedure does: `read`, or `write` on the whole graph. A deny of `execute` on it forbids it. `engram.checkpoint` needs the `server_admin` role |

A grant this release does not enforce refuses the boot, naming the grant by its
place and the pair it asks for. These are the pairs it enforces:

| action | server | realm, namespace | label, reltype | property | procedure |
|---|---|---|---|---|---|
| `read`, `write` | | allow, deny | allow, deny | deny only | |
| `delete`, `schema_write` | | allow, deny | | | |
| `execute` | deny only | | | | deny only |
| `decrypt`, `search` | | | | allow, deny | |
| `trace` | allow, deny | | | | |
| `export` | | allow, deny | | | |

- `traverse` and `admin` are read by the parser and enforced nowhere, so every
  grant of them is refused. A walk is a `read`, and administration comes from a
  built-in role.
- A `deny` of `execute` on a procedure this server does not have is refused,
  because it would forbid nothing. A procedure's name matches in any case.
- A grant on a realm covers every graph in it.
- A grant on a label or a relationship type covers only that part of the graph.
- A deny on a property hides it from reads, or keeps it from writes. See
  [Administration](../using/administration-grants.md#the-statements).
- A built-in administrative role cannot be granted tenant data.
- A condition on the principal's attributes is made by statement
  (`GRANT … WHERE`), not in this file.

A denial is refused with `Neo.ClientError.Security.Forbidden`, and is on the
audit trail before the client hears of it.

### Tracing is a privilege

With authentication on, the `/* engram:trace */` marker is honoured only for a
principal holding `trace` on `server`, or the `server_admin` role. A deny of
`trace` on `server` beats both. For anyone else the marker is ignored without an
error, because an error would tell an unprivileged client that tracing exists.
[`[trace]`](./configuration-limits.md#trace) applies only with authentication
off.

### Bookmarks are opaque

A bookmark is sealed, so it does not show the server's commit clock, and it
opens only in the realm that issued it.

### When a change takes effect

Revoking a grant, a role or an account's sessions takes effect at the session's
next statement, and so does a reloaded revocation list. A statement already
running finishes under the policy it started with. An expired credential is
refused with `Neo.ClientError.Security.TokenExpired`, and an open transaction is
rolled back.

The policy in this file is read at boot. [Administrative
statements](../using/administration.md) change it at run time: their changes are
kept in the store and applied on top of this file. What this file declares, only
this file changes.

## `[[namespace]]`

The graphs the server serves besides the default one, which is namespace 1 of
realm 1. A client that names any other coordinate is refused with
`Neo.ClientError.Database.DatabaseNotFound`, and no empty graph is created for
it. The message is the same for every refusal, so it does not tell a client
which graphs exist.

| key | type | default | accepted values | effect |
|---|---|---|---|---|
| `realm` | integer | required | | the tenant |
| `namespace` | integer | required | | the graph within it |
| `role` | string | `"tenant"` | `"tenant"`, `"system"` | a tenant's own graph, or a shared corpus. A `"system"` corpus must be in realm `0` |

The same namespace number may be declared in any number of realms. Namespace 1 of
realm 1 and namespace 1 of realm 7 are two graphs, separated by the realm in
every key. A system corpus's number is shared, so it cannot also be a tenant's.

A tenant's statement reads a system corpus with `USE NAMESPACE`, once one of its
roles is granted a read of it (`resource = "namespace:0/5"`). See
[Shared namespaces](../using/shared-namespaces.md). `CREATE NAMESPACE` declares a
namespace by statement.

## In the source

| What | Where |
|---|---|
| The keys, defaults and checks | [`crates/engram-server/src/config.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/config.rs): `FileAuth`, `FileLocal`, `FileCert`, `FileGrant`, `parse_resource` |
| The matrix of enforced grants | [`crates/engram-authz/src/model.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/src/model.rs): `ENFORCEMENT` |
| The login throttle | [`crates/engram-authz/src/throttle.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/src/throttle.rs) |
| Local accounts, lockout, certificate bindings | [`crates/engram-authz/src/authn.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/src/authn.rs): `LOCAL_KDF`, `KNOWN_SOURCES` |
| The bootstrap token | [`crates/engram-server/src/auth.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/auth.rs): `bootstrap`, `without_a_configuration_file` |
