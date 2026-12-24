# Deploying securely

This page configures a production server step by step, says why each step
matters, and then covers the harder case: keeping the server's data from the
machine that hosts it. Start from [Security posture](./security.md) if you have
not chosen what to protect yet.

> **How far this page is checked.** Its settings were checked against the code. A complete boot under
> `profile = "production"`, with an identity provider, OpenBao and revocation lists, was not run for this edition.
> Rehearse it before you depend on it.

## A complete configuration

This file serves TLS, takes client certificates and single sign-on, keeps the
unlock material and the audit beacons on volumes of their own, and exports the
trail. Every key is in [the configuration file](../reference/configuration.md).

```toml
profile = "production"

[tls]
certificate     = "/etc/engram/tls/server.pem"
private_key     = "file:/run/secrets/engram-tls-key"
client_auth     = "optional"
client_ca       = "/etc/engram/tls/workloads-ca.pem"
admin_client_ca = "/etc/engram/tls/admins-ca.pem"
crls            = ["/etc/engram/tls/workloads.crl.pem", "/etc/engram/tls/admins.crl.pem"]

[[namespace]]
realm     = 7
namespace = 1

# An administrator, with a certificate from the administrative authority.
[[auth.certificate]]
spiffe  = "spiffe://prod.example/people/alice"
subject = "alice"
realms  = []
roles   = ["security_admin"]
strong  = true

# An application of tenant 7.
[[auth.certificate]]
spiffe  = "spiffe://prod.example/ns/billing/sa/ingest"
subject = "billing-ingest"
realms  = [7]
roles   = ["writer"]

[[auth.role]]
name  = "writer"
realm = 7

[[auth.grant]]
role     = "writer"
action   = "read"
resource = "realm:7"

[[auth.grant]]
role     = "writer"
action   = "write"
resource = "realm:7"

[keys]
keystore    = "/var/lib/engram-keys/keystore"
unlock_file = "/run/secrets/engram-unlock"

[audit]
beacons = "/var/lib/engram-beacons/audit.beacons"

[[audit.export]]
kind    = "syslog"
address = "siem.example:6514"
tls     = true
ca      = "/etc/engram/siem-ca.pem"
```

```sh
engram-server 0.0.0.0:7687 --paged-dir /var/lib/engram/data --config /etc/engram/engram.toml
```

Read the boot's log. It names the configuration's digest and prints one
`WEAKENED DEFAULT` line for everything that runs weaker than the default. Two
servers that report one digest run one security configuration.

## Each step, and why

**Use the production profile.**
[`profile = "production"`](../reference/configuration-profiles.md#profile) refuses to run
with, among others: plaintext allowed off loopback, authentication or dual
control off, no `[keys]`, unlock material on the data's disk or in the
environment, data left in plaintext at rest, an audit trail that is off, drops
records or keeps its beacons on its chain's disk, a static OpenBao token, no row
budget, or no memory ceiling the server can enforce. The page lists every one.
It does not refuse `admin_step_up = false`, `lockout_minutes = 0`, a limit
turned off or a diagnostic switched on. Those it reports at boot.

**Turn on TLS wherever traffic crosses a network.** A login over plaintext sends
its password readable. `client_auth = "required"` accepts only clients holding a
certificate from your authorities. Administration and the bootstrap token need
TLS from loopback too, outside the development profile.

**Choose how each kind of client authenticates.**

- Applications: a client certificate or a machine user's key, so no password
  exists for them anywhere.
- People: your identity provider.
- Bootstrap and emergencies: a local account.
- Administrators: a second factor at single sign-on, or a certificate from an
  authority of their own, named by
  [`admin_client_ca`](../reference/configuration-tls.md#tls), under a binding marked
  `strong`. A strong binding refuses a workload authority's certificate by name,
  whatever identity it carries, even where `admin_step_up = false`.

**Keep token lifetimes short.** A token is honoured until it expires, so its
lifetime is how long revoking it takes. One longer than an hour is refused by
default. Turn on
[introspection](../reference/configuration-oidc.md#introspection--asking-whether-a-token-is-still-active)
where a revocation in the provider must bite within a minute.

**Keep revocation lists fresh.** Replace each file under
[`crls`](../reference/configuration-tls.md#tls) before its nextUpdate. A list past
it refuses the handshake of every certificate it decides. A replaced list
reaches open sessions at their next statement, so revoking a certificate takes
as long as delivering the list plus the reload interval. That holds with
`[tls.bao_pki]` as with a certificate from a file.

**Keep the unlock material off the data's disk.** Without `[keys]`, the keystore
and its unlock file are generated beside the data directory. That protects a
copied data directory and not a stolen disk. Configure
[`[keys]`](../reference/configuration-keys.md#keys) with split unlock, a passphrase,
OpenBao, or an unlock file on another volume. Then
[back the keys up, and verify the backup](./encryption-keys.md#back-up-the-keys-and-verify-the-backup):
losing them loses the data.

**Keep the audit trail's evidence apart from the trail.** The trail is on by
default, beside the data directory. Export it to your collector, and point
`beacons` at persistent, writable storage on another disk, best storage that can
only be appended to. The default is the configuration file's directory, so a
configuration mounted read-only, as a Kubernetes ConfigMap or Secret is, refuses
the boot until `beacons` names somewhere else. Storage a restart empties will
not do either: a chain whose beacons are missing refuses the boot. See
[The audit trail](./security-audit.md).

**Manage roles and grants with statements** once there is a
[first administrator](./administration.md#the-first-administrator), and grant no
more than a role needs. A grant on some labels reads or writes only those
nodes, a denied property is hidden or kept from writes, and `DELETE` can be
denied apart from `WRITE`. See [Grants and denies](./administration-grants.md).

**Protect the metrics listener.** It is plaintext HTTP that asks nobody who they
are. It is refused off loopback unless `allow_plaintext` is set, which the
production profile refuses. Scrape it from the same host or pod. See
[Prometheus](../reference/observability.md#turn-metrics-on).

**Keep the server inside a network boundary you control.** The
[limits](./security-tenancy.md#limits) stop one identity from flooding the
server, but a tenant's memory is kept apart from another's only in part.

## The running server and its host

The process holds the keys and the plaintext it serves. Whoever controls it, or
can read its memory, reads everything, and nothing in Engram can hide them from
the machine it runs on. The processor can hide them from that machine's host.
AMD SEV-SNP and Intel TDX run a *confidential virtual machine*: the processor
encrypts its memory under a key the host cannot read, and signs an
*attestation* of what the machine booted.

To use one, run the server inside it with `custodian = "bao"`, and have OpenBao
grant the server's login only against a verified attestation of that machine.
Engram has no setting for this and checks no attestation itself. The
attestation decides whether the server holds the credential it logs on to
OpenBao with.

```mermaid
sequenceDiagram
    participant A as Agent in the machine
    participant V as Attestation verifier
    participant S as Engram server
    participant B as OpenBao
    A->>V: the machine's attestation
    V-->>A: signed token, or a secret_id
    A->>S: written to memory-backed storage
    S->>B: login with that credential
    B-->>S: OpenBao token
    S->>B: unwrap the tenants' keys
```

### The login

The server logs on to OpenBao as
[`[bao.auth]`](../reference/configuration-keys.md#bao) says. Put the attestation
behind one of these:

- **A token from an attestation service.** An agent inside the machine has the
  machine's attestation verified, and writes the token the verifier signs to
  `jwt_file`. `method = "kubernetes"` sends it, with `role`, to `mount`: here an
  OpenBao JWT auth mount that trusts the verifier, whose role binds the claims
  the attestation carries. The server reads `jwt_file` again at every login, so
  the agent keeps a current token there.
- **An AppRole `secret_id` that a verifier delivers** once it has checked the
  attestation. The server reads the `secret_id` from its reference at every
  login: at boot, and whenever its token cannot be renewed. A verifier that hands
  out single-use `secret_id`s writes a fresh one before the next login needs it.

Have the verifier admit only the machine you enrolled, not every machine that
booted the image you expect. One that admits the image admits a copy of the
machine's disk booted on another confidential host.

### What must be measured, or encrypted by the machine

The attestation measures what the machine booted, not the files the server
reads afterwards. Each of these must be in the measured image (a root filesystem
under dm-verity whose hash the attested boot covers, for example) or on a disk
the machine encrypts and authenticates under a key released only against the
attestation:

- the server's binary;
- its configuration file, which says who may log on and which defaults are
  weakened;
- every file the configuration names for the server to trust or read a secret
  from: `[bao] ca`; the `[tls]` certificate, `client_ca`, `admin_client_ca` and
  `crls`; each `[[oidc.issuer]]` `ca`, and the platform's certificate store for
  each issuer that does not say `system_roots = false`; an audit syslog export's
  `ca`; `jwt_file`; the file behind every `file:` reference, a local account's
  verifier among them; and the `[audit]` beacons. A variable an `env:` reference
  names is as safe as whatever sets it;
- the keys directory: the `[keys]` keystore, its key table and the ledger beside
  it.

The configuration, and the files it names, may instead come from the verifier
with the credential, into memory-backed storage.

A host that can change any of them gets past the attestation, since the machine
still attests the image you expect:

| what the host replaces | what it gains |
|---|---|
| the configuration | a local account of its own, with its own password |
| `client_ca`, which the server reloads while it runs | certificates that log on as any `[[auth.certificate]]` identity that is not `strong` |
| `admin_client_ca` | certificates that log on as a `strong` identity too |
| `[bao] ca`, with OpenBao traffic sent through a server the host runs | every key OpenBao unwraps for the server, and its credential at the next login |

### Rolling the whole disk back

A disk the machine encrypts and authenticates keeps the host from changing it,
not from putting an older copy of the whole disk back. An older copy puts the key
table back with its ledger and with the witness the data directory keeps, so
nothing on the disk shows that the table's nonce streams were rewound. The server
then goes on using the same keys and streams. Its
[random counters](./encryption-restore.md#what-is-not-caught) make a repeated nonce very
unlikely, but keys destroyed since the copy are live again.

With `custodian = "bao"` the server also records the key table's generation in
OpenBao, outside the host, so a start that finds the table behind that record
treats it as [restored](./encryption-restore.md) and moves every
realm to fresh keys before it seals anything. The server's OpenBao policy must
let it read and write that secret. Its path, its policy and what happens when it
is missing are in
[Keys in OpenBao](./encryption-openbao.md#what-needs-openbao-to-answer).

With the built-in keystore nothing outside the host records the generation. Keep
what the server seals (the data directory, the audit trail, sealed exports) on a
disk the machine encrypts as well, where the host never reads two such values.

### What to keep from the host in the clear

- Deliver the OpenBao credential to memory-backed storage, or to a disk the
  machine encrypts, so the host cannot log on in the server's place.
- Take the TLS key from
  [`[tls.bao_pki]`](../reference/configuration-tls.md#tlsbao_pki--certificates-from-openbao-pki),
  which holds it in memory only.
- Serve TLS on every listener, with no `allow_plaintext`, and send the audit
  trail's syslog export with `tls = true`. The host carries the machine's network
  traffic.
- Put the [`[export]`](../reference/configuration-limits.md#export) `dir` in
  memory-backed storage or on a disk the machine encrypts, or make sealed exports
  only. A `{cleartext: true}` export is the graph's values, decrypted.
- Keep the server's log, its console and the audit export off any disk, console
  or network the host reads. The log names labels and properties by default, and
  values too under `trace_statement_text`. The audit export says who did what.
- Keep swap and core dumps off any disk the host reads in the clear.

### What you get, and what you do not

- **The host** (its hypervisor, its operator, a dump of its memory) reads at most
  the shape a copied data directory shows, plus the timing and size of the
  machine's disk and network traffic, and no value.
- **A copy of the machine** booted anywhere else, or a changed image, is granted
  no login and opens nothing.
- **Root inside the machine**, or anything that takes over the server's process,
  still reads everything.
- **What the host can make the server believe** by changing the data directory is
  what [Who can change what](./encryption-guarantees.md#who-can-change-what) says of anyone
  who writes the data files.

The protection is the processor's, within the guarantees its vendor makes. Keep
its firmware current.

## In the source

| What | Where |
|---|---|
| What the production profile refuses, what each boot reports | [`crates/engram-server/src/config.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/config.rs): `SecurityConfig::check_profile`, `weakened` |
| Refusals by listen address | the same file: `SecurityConfig::check_bind` |
| TLS, client certificates, reload, revocation | [`crates/engram-server/src/tls.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/tls.rs) |
| The OpenBao connection and its logins | [`crates/engram-bao/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bao/src/lib.rs), [`crates/engram-server/src/bao.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/bao.rs) |
| Tests | [`the_configuration_file.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/the_configuration_file.rs), [`openbao_end_to_end.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/openbao_end_to_end.rs) |
