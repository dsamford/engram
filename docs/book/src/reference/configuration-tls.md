# TLS and transport settings

These sections decide how clients reach the server: its certificate, whether
clients present certificates of their own, and whether plaintext is ever served.
This page covers `[tls]`, `[tls.bao_pki]` and `[transport]`.

```toml
[tls]
certificate     = "/etc/engram/tls/server.pem"
private_key     = "file:/run/secrets/engram-tls-key"
client_auth     = "required"
client_ca       = "/etc/engram/tls/workloads-ca.pem"
admin_client_ca = "/etc/engram/tls/admins-ca.pem"
crls            = ["/etc/engram/tls/workloads.crl.pem", "/etc/engram/tls/admins.crl.pem"]
min_version     = "1.3"
```

A driver connects with `bolt+s://`, or with `bolt+ssc://` to a server whose
certificate is self-signed.

## `[tls]`

| key | type | default | accepted values | effect |
|---|---|---|---|---|
| `certificate` | path | required | a path or `file:` reference to PEM, leaf first | the server's certificate chain. Leave it and `private_key` out when `[tls.bao_pki]` supplies them. Exactly one of the two must |
| `private_key` | reference | required | `file:`, `bao:`, `env:` | the server's private key, PEM. `env:` is a **weakened default**, refused under [`"production"`](./configuration-profiles.md#profile) |
| `client_auth` | string | `"none"` | `"none"`, `"optional"`, `"required"` | whether a client certificate is requested, and whether a connection without one is refused |
| `client_ca` | path | none | PEM bundle | the authorities client certificates are verified against. A `client_auth` other than `"none"` needs this or `admin_client_ca` |
| `admin_client_ca` | path | none | PEM bundle | the administrative authorities, which also verify client certificates. Only a certificate from one of these satisfies a [`strong` binding](./configuration-auth.md#authcertificate--certificate-identities). An authority in both bundles is administrative. Refused with `client_auth = "none"` |
| `crls` | list of paths | `[]` | PEM revocation lists | the client certificates revoked. Needs `client_ca` or `admin_client_ca`. See [Revocation](#revocation) |
| `min_version` | string | `"1.2"` | `"1.2"`, `"1.3"` | the oldest TLS version accepted |
| `reload_interval_secs` | seconds | `60` | `0` is taken as `1` | how often the files above are checked for replacement |

TLS 1.3 is preferred and TLS 1.2 accepted, with rustls's default cipher suites.
There is no cipher-list setting.

## Certificates reload without a restart

When any of the files changes, new handshakes use the new configuration.
Connections already open keep their TLS session.

- A replacement that fails to load is logged, and the previous configuration
  keeps serving.
- A reload that loads is recorded on the audit trail, naming the certificate it
  serves, before a handshake is served under it.
- Reloads are counted in `engram_server_tls_reloads_total` and
  `engram_server_tls_reloads_refused_total`.
- The keys TLS session tickets are sealed under survive a reload, so a client
  can resume a session started before it. The resumed certificate is held to the
  lists the reload serves.

A program that runs the server through the `engram-server` crate's
`engram_server::host::Host` can wait for a reload with
`host.control().wait_for_tls_reload(..)`. The `engram` crate's
`Database::serve` offers no such wait.

## What a client certificate gives a session

A verified client certificate gives its session:

- its subject;
- its URI subject-alternative names, which carry a **SPIFFE ID** when the
  certificate came from SPIRE or a service mesh;
- the SHA-256 of its public key;
- the configured authority nearest its leaf that its chain verified to, and
  whether that authority is one of `admin_client_ca`'s;
- the time its chain stops being valid: the earliest notAfter of the
  certificate and the intermediates its chain verified through;
- the issuer and serial number of each of those certificates.

[`[[auth.certificate]]`](./configuration-auth.md#authcertificate--certificate-identities)
binds these to a principal. A certificate the handshake accepts but the server
cannot read is refused, for example one with a serial number longer than
RFC 5280 allows. SNI selects nothing, because it is unauthenticated text the
client chooses.

### A connection lasts as long as its certificate

The connection is held to its certificate whatever its session logged on with,
a password or a token included. Once the certificate's chain has expired:

- the session's next statement is refused with
  `Neo.ClientError.Security.TokenExpired`, and a `LOGON` on that connection is
  refused before its credential is checked;
- a statement it is running is stopped within a tenth of a second;
- results it left unpulled drain as an
  [expired token's](./configuration-limits.md#limits) do, from the certificate's
  notAfter or its own credential's expiry, whichever came first.

`max_token_lifetime_secs` does not bound a certificate. Its lifetime is its
authority's to set, and a revocation list is what ends it earlier.

### Revocation

With any list in `crls`, every client certificate must be decided by a list:

- a certificate that no list decides is refused, so each authority in both
  bundles needs a list of its own;
- a list past its nextUpdate decides nothing. New handshakes of the certificates
  it would decide are refused until it is replaced. Sessions already open are
  not ended. The boot, or the first check after the list goes stale, logs its
  file once, and a reload logs it again if it is still stale.

Once a reload brings a list that names a certificate, or an intermediate on its
chain:

- new handshakes with it are refused;
- the session's next statement, `PULL` or `DISCARD` is refused, with a message
  saying the certificate has been revoked;
- a statement it is running is stopped, and results it left unpulled are
  released. The server asks the lists for these every tenth of a second;
- a connection that has not logged on is refused its `LOGON`, whatever it
  presents, before a password is checked.

A TLS session resumed from a ticket is held to the lists and the time of its
resumption. rustls takes the resumed certificate from the ticket without
verifying it, so the server verifies the chain again and closes the connection
if it no longer verifies. The client sees the connection close once the
handshake is done. The server logs the cause once for each source in a minute.

Under `[auth] mode = "off"` nobody logs on, and a certificate the server
verified is the only gate. Each statement is refused once the certificate has
expired or a list names it, with the same effects on running statements and
unpulled results, and each refusal is on the audit trail as a failed login is.

## Administrators need an authority of their own

Any authority the server trusts can put any SPIFFE ID or subject in a
certificate it signs. A workload authority, such as SPIRE or a service mesh,
could otherwise mint a certificate carrying an administrator's identity.

So a `strong` binding accepts only a certificate whose chain is verified,
signature by signature, up to an authority in `admin_client_ca`. The rules:

- The chain is named by the configured authority **nearest its leaf**, whatever
  order the client sends its intermediates in, and only along a path the
  revocation lists allow. A workload authority signed by the administrative root
  therefore names every certificate it issues, and an administrative issuing
  authority under a workload root names its own.
- A name proves nothing. An intermediate a workload authority signs under the
  administrative authority's name is still the workload authority's.
- A certificate from `client_ca` that matches a strong binding is refused with
  `Neo.ClientError.Security.Unauthorized`, whatever `admin_step_up` says. The
  message says the identity is accepted only from an administrative authority
  (`tls.admin_client_ca`).

Naming the authority costs each client-certificate handshake, a resumed one
included, one more verification of its chain.

## `[tls.bao_pki]` — certificates from OpenBao PKI

OpenBao PKI can sign the server's certificate instead of `certificate` and
`private_key`. The server generates the private key and never sends it anywhere:
a signing request goes to `<mount>/sign/<role>`, and the signed chain comes back.
Needs [`[bao]`](./configuration-keys.md#bao).

```toml
[tls.bao_pki]
role        = "engram-server"
common_name = "engram.example.com"
alt_names   = ["engram.example.com", "10.0.4.12"]
ttl         = "72h"
```

| key | type | default | accepted values | effect |
|---|---|---|---|---|
| `mount` | string | `"pki"` | a mount path | the PKI mount |
| `role` | string | required | a role name | the PKI role that decides what may be issued |
| `common_name` | string | required | a host name | the certificate's common name |
| `alt_names` | list of strings | `[]` | DNS names and IP addresses | its subject-alternative names |
| `ttl` | string | the role's | a duration as OpenBao writes it, such as `72h` | the lifetime asked for |

- The certificate is renewed at two thirds of its lifetime, and new handshakes
  use the new one.
- When OpenBao cannot sign, the current certificate keeps serving. The renewal
  is retried after five seconds, then twice as long after each failure in a row,
  up to a minute. Only an expired certificate stops new handshakes.
- A signed certificate that cannot be served yet, because a file does not load
  or the audit trail does not take the record, is kept and tried again. OpenBao
  is not asked to sign another meanwhile.
- `client_ca`, `admin_client_ca` and `crls` are still checked every
  `reload_interval_secs`, whether renewals succeed or fail.

The configuration's digest does not cover these keys.

## `[transport]`

| key | type | default | effect |
|---|---|---|---|
| `allow_plaintext` | bool | `false` | serve plaintext on an address that is not loopback. A **weakened default**, refused under `"production"` |

A server bound to anything but loopback, with no `[tls]`, refuses to start:

<!-- quoted from the source -->
```text
refusing to serve plaintext on 0.0.0.0:7687, which is not a loopback address: configure [tls] in the configuration file, bind to 127.0.0.1, or set `allow_plaintext = true` under [transport] …
```

Plaintext on `127.0.0.1` or `::1` needs no setting.

The metrics listener (`--metrics-addr`) follows the same rule. It serves
plaintext HTTP and authenticates nobody, so off loopback it is refused, before
the data directory is locked, unless `allow_plaintext` is set. It is then
reported as a weakened default.

<!-- quoted from the source -->
```text
refusing to serve metrics on 0.0.0.0:9464 (metrics_addr), which is not a loopback address: the metrics endpoint is plaintext HTTP and asks nobody who they are …
```

## In the source

| What | Where |
|---|---|
| The keys and their checks | [`crates/engram-server/src/config.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/config.rs): `FileTls`, `FilePki`, `FileTransport`, `SecurityConfig::check_bind` |
| Handshakes, reloads, renewal | [`crates/engram-server/src/tls.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/tls.rs): `RENEWAL_RETRY`, `RENEWAL_RETRY_MAX` |
| The metrics listener's rule | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `metrics_weakened` |
