# The configuration file

The configuration file is one TOML file that holds every security setting of a
server: TLS, authentication, keys, encryption, the audit trail and per-tenant
limits. You name it on the command line:

```sh
engram-server 0.0.0.0:7687 --data-dir /var/lib/engram/data --config /etc/engram/engram.toml
```

Security settings live here and nowhere else. A command line can be read by
every local user through `ps` and `/proc`, so no security setting is a flag or
an environment variable. Storage modes, memory bounds and tuning are
[command-line flags](./cli.md).

A database opened through the [library](../embedding/rust.md) takes the same
file as `Security::File(path)`, or its text as `Security::Toml(text)`.
`Security::Defaults` is the secure defaults below. `Security::Off`, the
library's own default, turns authentication, authorization and the audit trail
off.

## What you get without a file

Without `--config` the server runs the **secure defaults**:

| area | default |
|---|---|
| authentication | required. With no account configured every `LOGON` is refused, and the boot says so. No [bootstrap token](../using/administration.md#the-first-administrator) is minted, because it needs TLS |
| encryption at rest | on for a fresh data directory |
| audit trail | kept beside the data directory |
| plaintext | refused on any address but loopback |
| namespaces | only the default one, namespace 1 of realm 1 |
| client-chosen tracing | off |

## Which page has my setting

| section | what it sets | page |
|---|---|---|
| <a id="profile"></a>`profile` | how much the file may weaken: `"default"`, `"production"` or `"development"` | [Profiles and weakened defaults](./configuration-profiles.md) |
| <a id="tls"></a><a id="tlsbao_pki--certificates-from-openbao-pki"></a>`[tls]`, `[tls.bao_pki]` | the server's certificate, client certificates, revocation | [TLS and transport](./configuration-tls.md) |
| <a id="transport"></a>`[transport]` | plaintext off loopback | [TLS and transport](./configuration-tls.md#transport) |
| <a id="auth"></a><a id="authcertificate--certificate-identities"></a>`[auth]`, `[[auth.local]]`, `[[auth.certificate]]` | how clients authenticate, lockout, administration rules | [Authentication and grants](./configuration-auth.md) |
| <a id="roles-and-grants"></a>`[[auth.role]]`, `[[auth.grant]]`, `[[auth.bind]]` | roles and what they may do | [Authentication and grants](./configuration-auth.md#roles-and-grants) |
| <a id="namespace"></a>`[[namespace]]` | the graphs served besides the default one | [Authentication and grants](./configuration-auth.md#namespace) |
| <a id="oidcissuer--single-sign-on"></a>`[[oidc.issuer]]` | single sign-on with bearer tokens | [Single sign-on](./configuration-oidc.md) |
| <a id="keys"></a><a id="keystenant--customer-held-keys"></a>`[keys]`, `[[keys.tenant]]` | who holds the root keys, unlock material, rotation | [Keys and encryption](./configuration-keys.md) |
| <a id="encryption"></a>`[encryption]` | encryption at rest | [Keys and encryption](./configuration-keys.md#encryption) |
| <a id="bao"></a>`[bao]`, `[bao.auth]` | the OpenBao connection | [Keys and encryption](./configuration-keys.md#bao) |
| <a id="audit"></a>`[audit]`, `[[audit.export]]` | the audit trail and where it is exported | [The audit trail](./configuration-audit.md) |
| <a id="limits"></a><a id="limitsrealm--one-tenants-own-statement-timeout"></a>`[limits]`, `[[limits.realm]]` | what one identity and one tenant may take of the server | [Limits, diagnostics and exports](./configuration-limits.md) |
| <a id="diagnostics"></a>`[trace]`, `[diagnostics]` | what statements write to the server's log | [Limits, diagnostics and exports](./configuration-limits.md#trace) |
| <a id="export"></a>`[export]` | where the server writes export files | [Limits, diagnostics and exports](./configuration-limits.md#export) |
| <a id="load_csv"></a>`[load_csv]` | the folder `LOAD CSV` reads from | [Limits, diagnostics and exports](./configuration-limits.md#load_csv) |

Every section is optional.

## Rules the server enforces at boot

A file the server refuses exits with status 2 before the listener is bound. What
only the boot can find, such as an OpenBao that does not answer or an `[export]
dir` inside the data directory, refuses it later
([What a start refuses](./cli-startup.md#what-a-start-refuses)).

**Unknown keys refuse the boot**, at every level. A misspelt
`requre_client_cert` stops the server instead of leaving it running without
client certificates. The refusal names the line, the column, the key and its
table, and leaves out the value, which might be a misspelt secret:

<!-- quoted from the source -->
```text
the configuration file /etc/engram/engram.toml is refused: line 3, column 1, `passwrod` under [auth]: unknown field `passwrod`, expected one of …
```

**Secrets are references, never values.** A literal secret refuses the boot, so
the file itself is safe to commit to a configuration repository. A secret is
written as one of:

| reference | read from |
|---|---|
| `file:/path` | a file's contents |
| `env:NAME` | an environment variable. A [weakened default](#weakened-defaults) for every secret, and refused under `profile = "production"` |
| `bao:PATH#FIELD` | one field of a KV version 2 secret in the OpenBao that `[bao]` names, for example `bao:secret/data/engram/alice#phc` |

Neither OpenBao's own credential nor the keystore's unlock material can be a
`bao:` reference.

**Contradictions refuse the boot**, for example asking for client certificates
without naming the authority that issues them. So does a value the setting does
not take. These checks run after the file has parsed, so an entry of a list of
tables is named by its place, counted from 1:

<!-- quoted from the source -->
```text
the configuration is refused: auth.grant #2: effect is neither allow nor deny
```

**The effective configuration is reported at boot**: the file's path, its
profile, a digest of the settings, and one line for each weakened default.

```text
[engram-server] configuration: /etc/engram/engram.toml (profile production, digest 3f1c9a07b2e4d8a1)
```

The digest covers settings and references, never resolved secrets, and a comment
or a reformat does not move it. Two servers that report the same digest run the
same security configuration, with these exceptions, which the digest does not
cover: the keys of `[tls.bao_pki]`, and `slow_statement_ms` and `type_check`
under `[diagnostics]`.

## Profiles

Set `profile` at the top of the file, before any section.

| profile | effect |
|---|---|
| `"default"` | accepts every weakening the file asks for, and reports each at boot |
| `"production"` | refuses the weakenings a production server must not run with |
| `"development"` | as `"default"`, and also accepts administrative statements and the bootstrap token over plaintext from loopback |

[Profiles and weakened defaults](./configuration-profiles.md) lists everything
`"production"` refuses.

## Weakened defaults

A setting that relaxes a default is never silent. Each one is printed at boot
and written to the first record of the audit trail:

```text
[engram-server] WEAKENED DEFAULT: limits.concurrent_statements = 0: one principal may hold every worker the server has
```

The pages mark each such setting **weakened default**. The full list is in
[Weakened defaults](./configuration-profiles.md#weakened-defaults).

## Example: local development

Password accounts on loopback, with no TLS. Make each verifier with
`engram-server --hash-password > /etc/engram/admin.phc`, which reads the
password from standard input. In PowerShell, see
[the warning about `>`](./configuration-auth.md#authlocal--local-accounts).

```toml
# Local development. Loopback only, no TLS.
profile = "development"          # administer from loopback without TLS

[auth]
admin_step_up = false            # a password is enough to administer

# The administrator. Holds no tenant data.
[[auth.local]]
subject  = "admin"
verifier = "file:/etc/engram/admin.phc"
roles    = ["security_admin"]

# The application, in tenant realm 1, whose namespace 1 is the default graph.
[[auth.local]]
subject  = "app"
verifier = "file:/etc/engram/app.phc"
realms   = [1]
roles    = ["editor"]

[[auth.role]]
name  = "editor"
realm = 1

[[auth.grant]]
role     = "editor"
action   = "read"
resource = "realm:1"

[[auth.grant]]
role     = "editor"
action   = "write"
resource = "realm:1"

[[auth.grant]]
role     = "editor"
action   = "schema_write"
resource = "realm:1"
```

`security_admin` holds no tenant data, so the application has an account of its
own.

## Example: small production

One server with its certificate and keys in files. The unlock file must be off
the data's filesystem, and the beacon file off the audit chain's filesystem.
Both are checked at boot. Make the directories `/var/lib/engram-keys` and
`/mnt/engram-beacons` first. The first boot creates the keystore and the unlock
file in directories that exist.

```toml
# One server, certificates and keys from files.
profile = "production"

[tls]
certificate     = "/etc/engram/tls/server.pem"
private_key     = "file:/etc/engram/tls/server.key"
client_auth     = "optional"                       # administrators present one
admin_client_ca = "/etc/engram/tls/admins-ca.pem"

[keys]
keystore    = "/var/lib/engram-keys/keystore"
unlock_file = "/etc/engram/secrets/unlock"         # not on the data's filesystem

[audit]
beacons = "/mnt/engram-beacons/data.beacons"       # not on the audit chain's filesystem

# Two administrators, so that one can approve what the other asks for.
[[auth.certificate]]
spiffe  = "spiffe://example.com/admin/ana"
subject = "ana"
roles   = ["security_admin", "key_admin"]
strong  = true

[[auth.certificate]]
spiffe  = "spiffe://example.com/admin/ben"
subject = "ben"
roles   = ["security_admin", "key_admin"]
strong  = true

# The application's account, in tenant realm 1.
[[auth.local]]
subject  = "app"
verifier = "file:/etc/engram/secrets/app.phc"
realms   = [1]
roles    = ["editor"]

[[auth.role]]
name  = "editor"
realm = 1

[[auth.grant]]
role     = "editor"
action   = "read"
resource = "realm:1"

[[auth.grant]]
role     = "editor"
action   = "write"
resource = "realm:1"
```

The application's role cannot create an index or a constraint. Add a grant of
`schema_write` on `realm:1`, to this role or to one a deployment account holds, for
whoever manages the schema.

## Example: production with single sign-on and OpenBao

OpenBao holds the root keys and signs the server's certificate, and an identity
provider authenticates users. The server keeps no private key and no unlock file
on disk.

```toml
# Single sign-on; OpenBao holds the root keys and signs the server's certificate.
profile = "production"

[bao]
address = "https://bao.example.com:8200"
ca      = "/etc/engram/bao-ca.pem"

[bao.auth]
method = "kubernetes"
role   = "engram-server"

[tls]
min_version = "1.3"

[tls.bao_pki]
role        = "engram-server"
common_name = "engram.example.com"
alt_names   = ["engram.example.com"]
ttl         = "72h"

[keys]
keystore  = "/var/lib/engram-keys/keys"            # the key table is keys.table
custodian = "bao"

[audit]
beacons        = "/mnt/engram-beacons/data.beacons"
retention_days = 400

[[audit.export]]
kind    = "syslog"
address = "siem.example.com:6514"
tls     = true
ca      = "/etc/engram/siem-ca.pem"

[[oidc.issuer]]
issuer     = "https://auth.example.com"
audiences  = ["312345678901234567"]                # the project id
admin_orgs = ["298765432109876543"]                # the operator's organisation

[oidc.issuer.introspection]
endpoint      = "https://auth.example.com/oauth/v2/introspect"
client_id     = "engram"
client_secret = "bao:secret/data/engram/oidc#client_secret"

# A second tenant, beside the default graph in realm 1.
[[namespace]]
realm     = 2
namespace = 1

[limits]
statement_timeout_seconds = 600

[[limits.realm]]
realm                     = 2
statement_timeout_seconds = 3600
```

A token's organisation reaches a realm only once
[`BIND ORG`](../using/administration-roles.md#organisations) binds it.

## In the source

| What | Where |
|---|---|
| The file's tables, defaults and checks | [`crates/engram-server/src/config.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/config.rs): `FileRoot`, `SecurityConfig::parse`, `SecurityConfig::digest` |
| References to secrets | the same file: `Reference` |
| The boot's list of weakened defaults | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `boot_weakenings` |
| Tests | [`crates/engram-server/tests/the_configuration_file.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/the_configuration_file.rs) |
