# Profiles and weakened defaults

A profile says how much a configuration may relax the secure defaults. Read this
page when a production boot refuses a setting, or when a boot prints a
`WEAKENED DEFAULT` line and you want to know what it means.

## `profile`

```toml
profile = "production"
```

The key stands at the top of the file, before any section.

| value | effect |
|---|---|
| `"default"` (the default) | accepts every weakening the file asks for, and reports each at boot |
| `"production"` | refuses the weakenings in the table below, each by its setting's name, before anything is opened |
| `"development"` | accepts what `"default"` accepts. A plaintext connection from loopback may also run [administrative statements](../using/administration.md#who-may-run-them) and log on with the [bootstrap token](../using/administration.md#the-first-administrator) |

Under `"default"` and `"production"`, administrative statements and the
bootstrap token need TLS, from loopback as from anywhere else. A loopback peer
proves nothing about who is connecting: a proxy or sidecar on the same host
relays remote traffic from a loopback address. The boot therefore reports
`"development"` as a weakened default:

```text
[engram-server] WEAKENED DEFAULT: profile = "development": administrative statements and the bootstrap token are accepted over plaintext from loopback — any local process, or a proxy on this host relaying remote traffic, administers without TLS
```

A program's own [in-process sessions](../embedding/rust.md) cross no socket, and
administer without TLS under every profile.

## What `"production"` refuses

A refusal names its setting: `profile = "production" refuses
keys.allow_colocated_unlock: …`.

### Keys and secrets

| refused | why |
|---|---|
| no `[keys]` | the keystore a server generates keeps its unlock file on the data's filesystem, so a stolen disk carries the key to its own data |
| `allow_colocated_unlock = true` under `[keys]` | the same, for unlock material the file names |
| `unlock_env`, or an `env:` reference for `unlock_passphrase` or a share in `unlock_shares` | the environment is readable from `/proc`, inherited by every child process and captured by crash reporters |
| `unlock_file`, or a `file:` passphrase or share, on a platform that is neither Unix nor Windows | this build cannot check there who can read the file. Use `custodian = "bao"` |
| `method = "token"` under `[bao.auth]` | a static token is never replaced. When it expires, every key OpenBao holds stops opening, and a copy of it works until then. Use `approle` or `kubernetes` |
| an `env:` reference for `secret_id` under `[bao.auth]` | with the role id in the file, it logs in to OpenBao as the server, which unwraps every key OpenBao holds for it |
| an `env:` reference for `private_key` under `[tls]`, an issuer's `client_secret`, or a local account's `verifier` | the secret would be in the environment. Use `file:` or `bao:` |

### Authentication and network

| refused | why |
|---|---|
| `mode = "off"` under `[auth]` | every client, on loopback too, would run any statement unverified, and the audit trail could name nobody |
| `dual_control = false` under `[auth]` | one administrator alone could destroy a tenant's keys, which no backup undoes, open a realm to a whole organisation, take an encrypted column's reads off the record, release a legal hold, or erase a subject from the audit trail |
| `allow_plaintext = true` under `[transport]` | off loopback, credentials and data would cross the network readable |
| `marker = true` under `[trace]` | any client could trace its own statements into the server's log. Grant [`TRACE`](./configuration-auth.md#tracing-is-a-privilege) instead |
| `--auth-threads 0` | one tenant's burst of logins, while its identity provider or key manager does not answer, could hold every engine worker |

### Data at rest

| refused | why |
|---|---|
| `at_rest = false` under `[encryption]` | data files would hold plaintext values, which a copied disk, a backup or a replica reads |
| a data directory that already holds plaintext, with `at_rest` unset | the same. Set `at_rest = true`: the boot that does adopts what the directory holds, and seals every new write |
| `at_rest = true` over a `--data-dir` directory (or a library's durable one) that holds plaintext, or one switched earlier whose write-ahead log still holds records from before the switch | that directory's log is its whole history and is never checkpointed, so those records would stay in the clear for good. Serve the directory as a paged one (`--paged-dir`, or the library's `Options::paged`), whose checkpoints drop them, or rebuild it into a fresh directory |

### The audit trail

| refused | why |
|---|---|
| `enabled = false`, or no place to keep a trail (no data directory and no `dir`) | a production server keeps an audit trail |
| `full_policy = "fail_open"` | an attacker could turn the trail off by making load |
| `retention_days = 0`, or a class kept for 0 days under `retention` | the next rotation would drop every such record |
| `privileged` records kept for less time than `request_window_hours` under `[auth]` | after a restart, an `ERASE SUBJECT` request whose record had rotated away could be approved again, and would erase again |
| `beacon_interval_secs` above `300` | a kill, a crash or a power loss publishes no beacon, so that much of the chain's end could be cut unseen |
| the beacon file on the audit chain's filesystem, or one that cannot be compared with it | a disk that loses both loses the evidence of its own loss, and a writer who can cut the chain can cut its beacons to match. With no configuration file the default beacon file is beside the chain, so it is always refused |
| a `kind = "syslog"` export target without `tls = true`, its collector off loopback | every record would cross the network readable, and the collector could not tell one altered on the way |
| `--no-audit-aggregation` | a flood of failed logins could fill the trail's queue and refuse every tenant |

### Memory and workers

| refused | why |
|---|---|
| `--row-budget 0` | one tenant's statement could grow the process until the OOM killer ends every tenant's statements |
| `--memory-max-mb 0`, or a ceiling the server cannot enforce because it cannot read its own memory. Linux, Windows and macOS each can | the same, for the process over time. The row budget bounds one statement between the memory governor's samples and the ceiling bounds the process, so neither stands in for the other |
| `--no-realm-worker-share` | one tenant's sessions could hold every worker while another tenant's statement waits |
| `--realm-worker-reserve N` | the reserve-based share is under measurement, and production keeps the uniform share |
| `--measurement-build`, in a build compiled with a measurement switch | such a build may hold statements nothing can stop. See [A measurement build](./cli.md#a-measurement-build) |

The flags above have settings of the same meaning in the library and the C API
([Settings by name](./server-config.md#settings-by-name)), and those are held to
the profile too. The one exception is the memory ceiling: an embedded database
runs no memory governor (see [Known limits](../known-limits.md#embedding)), so
the library is held to the row budget alone.

### When each refusal is made

| found in | refused |
|---|---|
| the file, the command line, the beacon file's filesystem | with status 2, before the data directory is locked and the port bound |
| a data directory that already holds plaintext | with status 2, after the lock and the bind, before the store is opened or anything in the directory changes |
| a `--data-dir` log that keeps records from before its switch to encryption | with status 2, once the log has been read and before the audit trail opens |

The boot checks a configuration made in code against the profile again. A
program that opens a store itself and hands it to the server is held to it as
well: a store with a write-ahead log or a paged directory that does not seal at
rest is refused, and so is a store with no paged directory whose log keeps
plaintext records.

### What `"production"` accepts and reports

- `admin_step_up = false`: without a certificate authority or a single sign-on
  provider whose tokens count as strong, no administrator could step up.
- `lockout_minutes = 0`: the login throttle still slows a guesser.
- A local account's verifier weaker than the one `--hash-password` makes.
- The `[diagnostics]` switches.
- A limit under `[limits]` turned off.
- Plain `http://` to an OpenBao on loopback.
- `[export] dir`: a key holder can always take its own data out. A cleartext
  export written there is the graph's data outside the store's encryption, so
  the directory is reported at boot, and each cleartext export in the log and on
  its audit record.
- `--read-timeout-secs 0`: a connection that has not logged on is still closed
  at its login deadline, and one that has is held to its shares of the
  connections.
- What the boot finds, listed in the next section.

## Weakened defaults

Every setting that relaxes a default is reported at boot on a line of its own.
The same lines, in the same order, are the `weakened` list of the audit trail's
first record, and of an embedded database's open report.

| area | reported when |
|---|---|
| profile | `profile = "development"` |
| transport | plaintext is served off loopback, or `allow_plaintext` is set on loopback, where it has no effect; `--metrics-addr` is off loopback |
| authentication | `mode = "off"`; authentication is required and no account, certificate or issuer is configured; `admin_step_up = false`; `dual_control = false`; `lockout_minutes = 0`; a verifier weaker than this server's own; `--auth-threads 0`; the bootstrap token's file cannot be made readable by its owner only |
| logs | any of `marker`, `trace_statements`, `trace_counters`, `trace_plan`, `trace_statement_text` |
| secrets | a secret read from the environment; a static OpenBao token; an OpenBao reached over `http://` |
| keys | no `[keys]`, so the keystore is generated beside the data; `allow_colocated_unlock = true`; no verified keystore backup within `verify_backup_within_days`; a realm held by a customer key the file no longer declares |
| data at rest | `at_rest = false`; a directory holding plaintext served with `at_rest` unset; a write-ahead log that keeps records from before the switch to encryption, with their count |
| audit | no trail; `full_policy = "fail_open"`; `beacon_interval_secs` above 300; a retention of 0 days; `privileged` records kept for less than the request window; a syslog target off loopback without TLS; beacons on the chain's filesystem; `--no-audit-aggregation` |
| limits | a rate, a count or a timeout set to `0`; a share set to `100`; `list_values` set to `0` or under 1,000,000 |
| server | `--row-budget 0`; no memory ceiling, or one that cannot be enforced; `--read-timeout-secs 0`, or a `write_timeout` of none; `--no-realm-worker-share`; `--realm-worker-reserve`; a [graph-algorithm ceiling](./environment.md#graph-algorithm-ceilings) raised above its default; a measurement build |
| catalogue | a stored grant this release does not enforce; an organisation binding made for every issuer |
| exports | `[export] dir` under `profile = "production"` |

```text
[engram-server] WEAKENED DEFAULT: transport.allow_plaintext: serving plaintext on 0.0.0.0:7687 — credentials and data cross the network readable
[engram-server] WEAKENED DEFAULT: auth.mode = off: any client that reaches 127.0.0.1:7687 can run any statement
[engram-server] WEAKENED DEFAULT: encryption.at_rest = false: data files hold plaintext values — a copied disk, backup or replica reads them
[engram-server] WEAKENED DEFAULT: audit.enabled = false: no audit trail is kept — authentication, denials and administration on 127.0.0.1:7687 are recorded nowhere
```

The metrics listener is served only once the list is printed and on the record.

An embedded database opens with no listener, so its list describes the file as
seen from loopback. A listener it is served on later reports what serving there
adds, in the same `WEAKENED DEFAULT` lines and in a configuration record that
names the listener's address, before the listener accepts anything.

## A benchmark rig with security off

For a benchmark or a container network you control:

```toml
[auth]
mode = "off"
allow_off_loopback = true

[transport]
allow_plaintext = true

[audit]
allow_unaudited = true    # needed only by a server with no data directory
```

With authentication off nothing can be administered. To keep authentication and
administer from the same machine without TLS, use `profile = "development"`, as
in [local development](./configuration.md#example-local-development).

## In the source

| What | Where |
|---|---|
| The profile's refusals of the file's settings | [`crates/engram-server/src/config.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/config.rs): `Profile`, `SecurityConfig::check_profile` |
| The profile's refusals of the server's settings | [`crates/engram-server/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/lib.rs): `bounds_under_the_profile`, `auth_threads_under_the_profile`, `realm_worker_share_under_the_profile`, `audit_trail_under_the_profile` |
| The profile's rule for beacons | [`crates/engram-server/src/audit.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/audit.rs): `beacons_under_the_profile` |
| The weakened defaults | `SecurityConfig::weakened` in `config.rs`, `boot_weakenings` in `lib.rs` |
| Tests | [`crates/engram/tests/a_production_database_refuses_each_weakening_and_opens_with_split_unlock.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/tests/a_production_database_refuses_each_weakening_and_opens_with_split_unlock.rs) |
