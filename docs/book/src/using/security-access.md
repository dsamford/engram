# Access: who a client is, and what it may do

A client proves an identity at `LOGON`, is bound to one graph it may use, and
has every statement authorized against that graph. This page follows a session
through those steps, and says when a changed grant, a revocation or an expired
credential takes effect.

```mermaid
stateDiagram-v2
    [*] --> Connected: TCP, then TLS
    Connected --> LoggedOn: HELLO, then LOGON verified and bound
    Connected --> [*]: LOGON refused, or deadline passed
    LoggedOn --> LoggedOn: each statement authorized
    LoggedOn --> Connected: LOGOFF
    LoggedOn --> Ended: credential expired or sessions revoked
```

## The three kinds of identity

| kind | for | configured in |
|---|---|---|
| client certificate, by SPIFFE ID, subject or key | applications, and administrators under a `strong` binding | [`[[auth.certificate]]`](../reference/configuration-auth.md#authcertificate--certificate-identities) |
| OpenID Connect access token | people and machine users | [`[[oidc.issuer]]`](../reference/configuration-oidc.md#oidcissuer--single-sign-on) |
| local account, a password with an argon2id verifier | bootstrap and emergencies | [`[[auth.local]]`](../reference/configuration-auth.md#authlocal--local-accounts) |

Each identity is a **subject** and the **issuer** that vouches for it: `local`,
`cert`, or an issuer's URL. It belongs to one or more realms and holds roles.
There is no default credential. An identity with no role reads nothing.

With `mode = "off"` under `[auth]`, a driver's `LOGON` succeeds whatever it
carries, and the credential is ignored: no principal is bound, nothing is
recorded under the name it gives, and every administrative statement is refused.

## What happens before login

- **`HELLO` binds nothing.** The realm and namespace it names are a claim. Its
  reply gives an unauthenticated client the server's name without its version, a
  random connection id and, only for a manifest negotiation, the protocol
  version. It says nothing about any tenant, graph or account. The server's
  version, cache budget, per-statement parallelism and worker count come in
  `LOGON`'s reply. On Bolt below 5.1, `HELLO` carries the credentials and is
  answered after they verify.
- **Nothing runs.** Every other message is refused until `LOGON` succeeds.
- **Little is accepted.** A message holds at most 64 KiB and 4,096 decoded
  values, and a principal or credential at most 16 KiB.
- **Time and places are bounded.** A connection has 10 seconds to log on
  (`login_deadline_secs`). At most 64 connections (`unauthenticated_connections`),
  8 from one address (`unauthenticated_per_source`), may be waiting to. See
  [Limits](./security-tenancy.md#limits).

## What `LOGON` binds

The server verifies the credential, then decides the graph:

1. If `HELLO` named a realm, that is the realm asked for. If it named none and
   the identity belongs to exactly one, that is the realm. If `HELLO` named no
   namespace, the default one is used.
2. The identity must belong to the realm, and hold a grant to read, write or
   delete something in the graph. Otherwise the `LOGON` is refused. A graph the
   server does not serve is refused too, and no empty graph is created for it.
3. An administrator that named no graph and may use none is bound to **no
   graph**. Its session runs administrative statements and the server procedures
   that act on no graph, and nothing else.

A login is refused with one message, `authentication failed`, whether the
account is unknown, locked or given a wrong password. An identity that did
authenticate is told by name what it must change: it may not open the graph, its
token's subject is longer than 4,096 bytes, a strong binding needs another
authority, its attributes are past their bounds, or its tenant's
[audit subject table](../reference/configuration-audit.md#audit) is full.

### Single sign-on tokens

- **Only a configured issuer, a configured audience and a closed list of
  algorithms** are accepted. Shared-secret algorithms are not on the list.
- **The server decides the realm.** A token names its organisation. Its realm is
  what [`BIND ORG`](./administration-roles.md#organisations) bound that
  organisation to for that issuer, never the token's claim. An organisation
  nobody bound logs on to nothing.
- **A role counts only where the token's own organisation granted it.** A server
  role counts only from an organisation listed in `admin_orgs`.
- **Lifetime is bounded.** A token valid for more than an hour is refused
  (`max_token_lifetime_secs`), since its lifetime is how long revoking it takes.
  A token without `iat` does not say when it was issued, and is refused while its
  subject has any session revocation.
- **Introspection fails closed.** With it on, a provider that cannot be reached
  refuses the login.
- **A provider cannot be made to work, or to stop the server.** An unknown signing
  key forces a refetch at most once a minute. A provider that fails is asked
  again after 1 second, doubling to a minute, and a login that needs it meanwhile
  is refused at once as transient. Requests to providers never hold every thread
  that verifies logins, unless there is only one.

### Client certificates

A connection is held to its client certificate for as long as it is open,
whatever its session logged on with, and with authentication off too.

- Once the earliest `notAfter` of its verified chain has passed, its next
  statement and any `LOGON` on it are refused, and a running statement is stopped
  within a tenth of a second.
- Once a reloaded revocation list names the certificate, or an intermediate its
  chain verified through, the same happens, and the results it left unpulled are
  released.
- A list past its nextUpdate decides nothing. It refuses the handshake of every
  certificate it would decide until it is replaced, and ends no open session. The
  boot, or the first reload check after that, names the list once in the log.
- A TLS session resumed from a ticket is verified again against the lists and the
  time of its resumption. A reload keeps the ticket keys, so clients resume across
  it.
- A certificate the handshake accepts but the server cannot read, such as one
  whose serial number is longer than RFC 5280 allows, is refused: nothing could
  end its session. So is a chain holding a key `rustls-webpki` distrusts as
  compromised, at the handshake and at resumption. The log and the audit trail
  name the reason.
- That list of distrusted keys also applies where the server is the client. An
  OpenBao whose certificate chain holds one is refused before anything is asked of
  it. An identity provider whose chain holds one counts as an outage to the logins
  that need it.

[`[tls]`](../reference/configuration-tls.md#tls) has the settings.

## What each statement is authorized for

A statement is authorized by everything it does, at any nesting: in a
`CALL { … }` body, a `UNION` arm, a `FOREACH`, an `EXISTS` or `COUNT` subquery.
Absence is a denial, and a deny beats every allow. The first thing the session
lacks refuses the statement with `Neo.ClientError.Security.Forbidden`, naming
it, and the refusal is on the audit trail before the client hears of it.

[Grants and denies](./administration-grants.md) has the whole model: which
actions exist, what each statement needs, and what a session held to some labels,
types or properties sees.

Three things a client sends are refused rather than ignored:

- **`imp_user`**, since impersonation is not supported. An application that asks
  to impersonate a user is told it cannot, rather than run with its own rights.
- **A `db` naming anything but the session's own graph.**
- **A write in a transaction or statement opened with `mode: "r"`.**

A **node, relationship or path sent as a parameter** is refused at any depth, with
`Neo.ClientError.Statement.TypeError`. No id a client chose is carried past the
checks to a node the session cannot see.

**Another namespace** is read only through
[`USE NAMESPACE`](./shared-namespaces.md), only when it is a shared namespace or
the tenant's own, and only with a grant on it. Every refusal is the same message.

## When a change reaches a session

| change | takes effect |
|---|---|
| a grant, deny, role or role binding made or taken away | at the session's next statement. A statement already running finishes under the policy it started with |
| `VALID UNTIL` of a grant passes | the same |
| `REVOKE SESSIONS`, a credential's expiry, a revoked certificate | a running statement is stopped, an open transaction is rolled back, and the next statement is refused |
| `UNBIND ORG`, or an organisation bound to another realm | the session is refused at its next statement, and logs on again |
| `DESTROY KEYS`, `DROP NAMESPACE`, `DROP REALM` | from the record on, for every session, open ones included |

A results stream opened before a **credential's expiry** drains while its client
reads it, for at most ten minutes (`expired_stream_drain_secs`). A `PULL` after
that is refused. See [Result paging](./result-paging.md).

### `COMMIT` is checked too

A transaction's writes are published at `COMMIT`, not as its statements run. So
`COMMIT` is checked as a statement is, and a refused `COMMIT` publishes nothing.

- A credential that expired, sessions that were revoked, or an organisation that
  left the realm since the last statement refuse it.
- When the session's grants changed after a statement wrote, `COMMIT` decides the
  writes again by what they would publish. If the session may no longer write or
  delete in the graph, or write a label, relationship type or property the
  transaction changed, the `COMMIT` is refused, naming it. The code is
  `Forbidden`, or the transient `Neo.TransientError.Transaction.Outdated` when
  only which labels, types or properties it may write narrowed.
- A label added and removed again, or a property set back to its old value, is no
  change. A grant changed on something the transaction did not write takes nothing
  from it. A `COMMIT` whose grants did not change decides nothing again.

`ROUTE` is checked for an expired credential and revoked sessions as well.

### `LOGOFF` leaves nothing behind

`LOGOFF` releases open result streams, an explicit transaction and a
point-in-time transaction, as `RESET` does. The next principal on the connection
cannot pull, commit or read through the previous one's work. The session returns
to the graph a new connection starts on, where no statement that needs a graph
runs until a `LOGON` binds one.

## Failed logins

A failed login is throttled in three ways at once:

| counted for | holds back | so that |
|---|---|---|
| one claimed account, from anywhere (passwords only) | that account wherever it is claimed from | password spraying from many addresses is slowed |
| one claimed account at one address | that account at that address | a source's guesses at one account back it off there |
| one address, by the number of accounts it has failed against | accounts that have not logged on from there, or have failed there since | credential stuffing from one address is slowed |

Three failures are free. The next waits 250 ms, and each one doubles the wait, up
to five minutes. A count starts afresh after five quiet minutes past its last
wait. An account that logs on clears its own failures.

**An address** is an IPv4 address or an IPv6 /64. An IPv4 client heard through a
translator in the well-known prefix `64:ff9b::/96` is counted as its IPv4 address.
A translator with a prefix of its own is not recognised.

**Lockout.** A local account locks after 5 failures in a row, for 15 minutes
(`lockout_failures`, `lockout_minutes`). At each of the 16 addresses it logged on
from most recently, only its failures there lock it.

**What a stranger can and cannot do:**

- One who knows a local account's name cannot lock it out of, or hold it back at,
  an address it has logged on from, unless they share that address (one IPv4 NAT,
  one IPv6 /64). At any other address they can.
- Tokens and certificates are held back only at the addresses they failed from.
  Anyone can name a token's subject in a token that does not verify, so such a
  forgery does not hold the subject back at an address it has logged on from. At
  an address they share that it has not logged on from, it does.
- A token whose signature verified and that was then refused (another audience,
  expired past the allowed skew, reported inactive, a subject that is too long) is
  the subject's own failure. One the server refused afterwards, for revoked
  sessions or too long a lifetime, is counted against no one.
- A flood of failures cannot push out the record that an account logged on from an
  address.

**After a restart.** Local accounts' 16 addresses are kept in the data directory,
in a file readable by the server's owner only and sealed under the server's own key
wherever it keeps one. A server with no data directory keeps them in memory, so
until an account logs on after a restart, failures from anywhere lock it
everywhere.

**Timing.** An unknown account and a locked one are verified against a decoy
hashed at the costs of the most costly verifier configured, so the two take as
long to refuse as each other. Every failure is
[audited](./security-audit.md#what-is-recorded), naming the source and the claimed
account as pseudonyms. A throttled attempt is refused before its credential is
looked at, and is not told how long to wait.

**Verifying takes threads of its own**, two by default (`--auth-threads`), never
those that run statements. A slow provider or a password's key stretching holds up
no other session's statement. A login that finds 64 already waiting
(`--auth-queue`), or 8 from its own address and never more than half the queue, is
refused at once with `Neo.TransientError.Request.NoThreadsAvailable`, which a
driver retries.

## Exports

A key holder with the right grants can always get cleartext out. An export is a
statement, run under the session's grants and keys like any other:

```cypher
CALL engram.export.nodes('Person')                         // to the client
CALL engram.export.relationships('KNOWS')                  // a type's relationships, to the client
CALL engram.export.file('Person', 'people.sealed')         // a file on the server, sealed
CALL engram.export.file('Person', 'people.jsonl', {cleartext: true})
CALL engram.export.file('Person', 'people.parquet.sealed', {format: 'parquet'})
CALL engram.export.file('KNOWS', 'knows.sealed', {relationships: true})
```

**To the client** an export is cleartext, as any result is, and needs `READ`. An
encrypted property is in it only for a session holding `DECRYPT` on it. It is held
to the statement's row budget.

**To a file on the server** (`engram.export.file`):

- It needs the `EXPORT` grant on the graph, and on every graph the statement reads
  through `USE NAMESPACE`. A deny on one of them refuses the statement.
- It goes only into the configured
  [export directory](../reference/configuration-limits.md#export), never the data
  directory. A directory that lets anyone but its owner in is refused at boot, and
  at the next export if it is opened to others later.
- It is **sealed** by default, under the graph's own key. A shred of the realm or a
  `DROP NAMESPACE` takes the file with it.
- `{cleartext: true}` writes it in the clear, and is refused by name when it names
  an encrypted property the session cannot decrypt, or a property its scope
  denies. Under `profile = "production"` it is reported as a weakened default, in
  the log and on its audit record.

`engram-server open-export FILE --config FILE` opens a sealed file. It records the
opening on the audit trail before it prints or writes anything, so where a trail is
kept, stop the server first: the command is refused while a server holds the
[key table](./encryption-keys.md#one-server-per-key-table). `--out OUT` writes
to a new file, outside the data directory, that only its owner may read. A Parquet
export is always opened that way.

**Every export is on the audit trail**: the graph, the label (a relationship type
is written `[:TYPE]`, and a label holding `[`, `:`, `]` or a backquote is written
in backquotes, so no label reads as a type), how many rows, where they went, and
the encrypted properties that left decrypted. A file whose record the trail refuses
is removed, and the statement fails. **A crash before the record is durable can
leave a file, sealed or in the clear, with no record** (see
[Known limits](../known-limits.md)).

**A session held to a scope below the graph** exports what its scope reads. A
hidden node, or a relationship with a hidden end, is not in the export. A denied
property is left out of every row, and is not named among those decrypted or
withheld. A denied label, or a relationship type it does not show, is refused by
name. An export of a label outside those its roles are granted holds only the
nodes that also carry a granted one, often none.

The **offline tools** (`engram-server export` and `import`, and the library's) are
the key holder's. Given no keys, they refuse an encrypted directory rather than
write its values in the clear. See [Datasets](./datasets.md). The **change feed**
hands each value over sealed as its tenant's envelope, with its key id and a
plaintext routing header, and opens one only through the reading statement's keys.

## Bookmarks and change-feed positions

A bookmark is sealed, and opens only in the realm that issued it. It names its own
graph's latest commit, so it shows no server-wide commit count, and two equal
bookmarks say nothing about another tenant. Its nonce is derived from what it
seals, so two different bookmarks never share one, across every rotation of the
bookmark key.

A change-feed event's id depends on what its session may see: it names the encrypted properties withheld from the
session, and the column key each other one is read under. Two sessions that see different properties hold different
ids for one change. A write to a property withheld from a session is no change to it.

A session bound to no graph is handed no bookmark, and is refused the snapshot
procedures `engram.snapshot.pin`, `.list` and `.release`: a point of the graph it
stands on would move with a tenant's commits.

## Embedded databases

A database opened inside a program with `Security::Off`, the library's default,
authenticates nobody. It has no authorization and no audit trail, and the program
is the only principal. Opened with `Security::Defaults`, `Security::File` or
`Security::Toml`, it runs under a configuration, and an in-process session is
authenticated, authorized, limited and audited by the same code a Bolt connection
is.

- **In-process sessions** cross no socket. They administer without TLS in every
  profile, after the same step-up. Their failures back off each account and are
  never counted against an address, and they take no place under the connection
  caps.
- **A client the program relays** (`Database::authenticate_from`) is throttled
  under the label the program gives it, a label that is an IPv6 address by its /64.
  It takes its place under the per-identity and per-tenant connection caps. It is
  never a loopback peer, so it administers nothing.
- **A database that authenticates nobody is not served over Bolt** unless the
  program says `ServeOptions::allow_unauthenticated()`, and
  `allow_off_loopback()` as well to listen anywhere but this machine.

See [Serving an embedded database](../embedding/serving.md).

## In the source

| What | Where |
|---|---|
| Local, certificate and bootstrap authenticators, lockout | [`crates/engram-authz/src/authn.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/src/authn.rs): `LocalAuthenticator`, `CertificateAuthenticator`, `KNOWN_SOURCES` |
| Login backoff | [`crates/engram-authz/src/throttle.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/src/throttle.rs): `LoginThrottle`, `ThrottleConfig` |
| Tokens, signing keys, introspection | [`crates/engram-oidc/src/authenticator.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-oidc/src/authenticator.rs), [`claims.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-oidc/src/claims.rs) |
| The compiled policy, its expiry and revocation | [`crates/engram-authz/src/policy.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/src/policy.rs): `SessionPolicy::compile`, `revalidate` |
| `LOGON`, `COMMIT`, statement authorization | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs): `secure_logon`, `finish_logon`, `authorize` |
| Known addresses kept across a restart, bookmark keys | [`crates/engram-server/src/auth.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/auth.rs) |
| Exports | [`crates/engram-server/src/export.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/export.rs) |
| Tests | [`authentication_over_the_wire.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/authentication_over_the_wire.rs), [`single_sign_on.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/single_sign_on.rs), [`no_tenant_can_stall_or_lock_out_another.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/no_tenant_can_stall_or_lock_out_another.rs), [`an_export_is_a_statement_under_its_principals_keys_and_grants.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/an_export_is_a_statement_under_its_principals_keys_and_grants.rs) |
