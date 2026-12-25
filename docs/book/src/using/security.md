# Security posture

This page says what an Engram server protects, what it does not, and who can
read what. Read it before you expose a server to a network, and use its links
to assess any one control in detail.

**The short version.**

- **Clients authenticate by default.** A server refuses every `LOGON` until its
  [configuration file](../reference/configuration-auth.md#auth) names local
  accounts, client certificates or a single sign-on issuer.
- **The server decides which tenant a session is in.** What a client claims is
  bound only if its identity belongs there. Each statement is then authorized
  by what it does.
- **Off loopback, TLS, authentication and an audit trail are required.** A
  server refuses to start without any of them unless its configuration file
  allows it by name, and it reports each such weakening at every boot.
- **Administration is separate from data.** Administrators use
  [statements](./administration.md), over TLS and after a step-up. An
  administrator of the server reads no tenant's data. What cannot be undone
  waits for a second administrator.
- **Data files are encrypted at rest** by default in a new data directory. A
  default install keeps its unlock material on the data's disk, so **a stolen
  disk carries both**: see [Deployment checklist](#deployment-checklist).
- **Keep the server inside a network boundary you control.** No tenant has a
  memory pool of its own, and no outsider has tested the server's security.

A *realm* is a tenant. A *namespace* is one graph of a realm, written `7/1` for
namespace 1 of realm 7.

## Trust boundaries

The diagram shows what each side of the server is trusted with. Everything
outside the server process is untrusted, except where the table below says what
it holds.

```mermaid
flowchart LR
    client["Client"] -->|"TLS, LOGON"| gate["Authentication"]
    idp["Identity provider"] -->|"signing keys"| gate
    gate --> authz["Authorization per statement"]
    authz --> engine["Engine: one graph per session"]
    authz --> trail["Audit trail"]
    engine -->|"sealed values"| files["Data files"]
    keys["Keystore or OpenBao"] -->|"unwrapped keys"| engine
    trail --> chain["Chain"]
    trail --> beacons["Beacons, kept elsewhere"]
```

| boundary | what crosses it | what holds it |
|---|---|---|
| client to server | credentials, statements, results | TLS off loopback, a login deadline, bounded messages, [authentication](./security-access.md) |
| session to graph | reads, writes, procedure calls, exports | [grants](./administration-grants.md), checked for each statement and at `COMMIT` |
| tenant to tenant | nothing but [shared namespaces](./shared-namespaces.md) a tenant is granted | the realm in every key, a key per namespace, [per-tenant shares](./security-tenancy.md) |
| server to disk | sealed values, and the graph's shape in the clear | [encryption at rest](./encryption.md), keyed hashes and beacons |
| administrator to server | roles, grants, keys | TLS, a step-up, separate duties, [a second approval](./administration-dual-control.md) |

## Who can read what

| someone who has… | what they read |
|---|---|
| network access and no identity | nothing: every statement needs a login, and plaintext is refused off loopback |
| a login to one tenant | what its grants allow in that tenant's graphs, and in [shared namespaces](./shared-namespaces.md) it is granted. Never another tenant's data, and never another tenant's activity from a bookmark |
| a login, without `DECRYPT` on an encrypted column | everything else it is granted. The column reads as absent, and any use of its value is refused |
| an administrative role | what its duty lists: roles and grants, namespaces, pending requests, which properties are encrypted. No tenant data: no built-in role reads any, and a session holding a server role takes none from any other role it holds |
| a copied data directory, a backup of it or a replica's files, without the keys | the graph's [shape](./encryption-guarantees.md#what-is-not-encrypted), which includes the ids that exist and connect, and no value |
| a stolen disk | the same, when the unlock material is elsewhere, as `profile = "production"` requires. **Everything** on a default install, whose generated keystore and unlock file share the data's disk |
| only the tenant keys, handed to a replica, backup or change-data-capture operator | every value **but the encrypted columns**. Rarely a real deployment: column keys share the key table and custodian with the tenant keys, so whoever holds the keystore or the OpenBao access holds both |
| root on the running server | everything: keys are in its memory |
| the host of a [confidential virtual machine](./security-deployment.md#the-running-server-and-its-host), under every condition set there | at most the graph's shape, plus the timing and size of the machine's disk and network traffic. A host that can change the server's binary, its configuration or a file the configuration names gets past the attestation, and reads everything |

[Encryption](./encryption-guarantees.md#who-can-read-what) sets out the rows about files
and keys in full.

## What is not protected

- **The running server's memory.** Nothing protects against root on the
  running server, or anything that takes over its process.
- **Rollback and deletion of files.** Someone who can write the data files but
  holds no key cannot make the server accept a value, row, index or grant it
  did not write. They can still delete rows or files, or put an older copy
  back. Nothing inside a data directory can prove it is the newest copy. The
  [audit trail](./security-audit.md), with its beacons kept elsewhere, is the
  evidence.
- **The graph's shape.** Ids, connections, sizes and times are not encrypted.
- **Memory between tenants, in part.** Some budgets are divided and some
  results are capped, but [no tenant has a pool of its own](./security-tenancy.md#what-is-not-isolated).
- **Tenants' speed.** Tenants share one process, one store and its write path,
  so one can slow another with legitimate work within its limits.
- **Column keys apart from tenant keys.** Both live in one key table, under one
  custodian.
- **The origin of a release before 0.3.0.** Those carry no signature. Check a
  later one yourself: see [Verifying a release](#verifying-a-release).
- **A database that authenticates nobody.** One opened inside a program through
  the library has security off unless the program turns it on. See
  [Embedded databases](./security-access.md#embedded-databases).

[Known limits](../known-limits.md#security) lists every known absence.

## Deployment checklist

Set [`profile = "production"`](../reference/configuration-profiles.md#profile). It
refuses to boot on most of the mistakes below. Then, in this order:

1. Turn on TLS, and give clients certificates or single sign-on tokens.
2. Name the first administrator, and give administrators a certificate
   authority of their own or a second factor.
3. Keep the unlock material off the data's disk: split unlock, a passphrase,
   OpenBao, or an unlock file on another volume.
4. Keep the audit trail's beacons on persistent storage on another disk, and
   export the trail to your collector.
5. Grant no more than each role needs. Deny by name what a role must never see: a grant on one label also shows
   that label's nodes that [carry others](./administration-grants.md#hidden-nodes-and-relationships).
6. Keep the server inside a network boundary you control. An unpublished
   address, a non-standard port or a missing DNS record is not a control.

[Deploying securely](./security-deployment.md) has a complete configuration
file and the reason for each step.

## The detail pages

| page | answers |
|---|---|
| [Deploying securely](./security-deployment.md) | How do I configure a production server, and protect it from its own host? |
| [Access](./security-access.md) | How is a client authenticated, what may it do, and when does a revocation bite? |
| [Tenancy and limits](./security-tenancy.md) | What keeps tenants apart, and what may one identity or tenant take? |
| [The audit trail](./security-audit.md) | What is recorded, what can the trail prove, and what do I do when it is refused? |
| [Hardening](./security-hardening.md) | How does the server hold up against hostile bytes, files and dependencies? |
| [Administration](./administration.md) | Which statements manage roles, grants, tenants, holds and approvals? |
| [Encryption](./encryption.md) | What is encrypted, under which keys, and how are keys kept, rotated and destroyed? |

## Verifying a release

**0.3.0 is the first signed release.** Earlier ones have no signature or
attestation to verify. The release workflow signs each asset, with no key to
lose: the signature binds each file to the repository, the workflow and the tag
that built it. With
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/):

```sh
cosign verify-blob engram-server-x86_64-unknown-linux-gnu.tar.gz \
  --bundle engram-server-x86_64-unknown-linux-gnu.tar.gz.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/dsamford/engram/.github/workflows/release.yml@refs/tags/<tag>
```

Type the command from this page. Releases are built, signed and tagged in
`dsamford/engram` and nowhere else, so the identity names it; fill in `<tag>`
yourself, from what you knew before you downloaded anything: the tag of the
release you downloaded, such as `v0.3.0`. `cargo xtask docs` fails unless this
page and `SECURITY.md` name that repository, exactly, in every verification
command they give.

Take neither the command nor the tag from anything that came with the assets,
and run no command or script that did. Whoever could replace an asset could
replace a file beside it too, and a check they wrote would report whatever they
liked. The release workflow runs this same command on every asset before it
publishes any, and publishes no script of its own.

**Never use a regular expression for the identity.** A pattern that matches the
workflow's path also matches a workflow of that name in any other repository,
and anyone can make one of those sign an asset that passes. `cargo xtask docs`
refuses a pattern in this book, in `SECURITY.md` and in the workflows.

The SBOM, `engram-server.cdx.json`, will be verified the same way, and lists
every crate compiled into the binary with its version and licence.

Each asset will also carry a build-provenance attestation, made by the same
workflow in the same run and kept by GitHub against the asset's digest. The
signature says the release workflow signed the file; the attestation says
which repository, workflow, commit and run built it. Check it with the
[GitHub CLI](https://cli.github.com/), logged in to GitHub:

```sh
gh attestation verify engram-server-x86_64-unknown-linux-gnu.tar.gz \
  --repo dsamford/engram \
  --cert-identity https://github.com/dsamford/engram/.github/workflows/release.yml@refs/tags/<tag>
```

Fill in `<tag>` as for cosign, from what you knew before you downloaded
anything, and check the SBOM the same way. Name the signer with
`--cert-identity`, which must match exactly. The CLI's `--signer-workflow`
matches as a prefix, so it also passes that workflow at another ref, a branch
included; `--signer-repo` accepts any workflow of the repository, and
`--owner` any repository of the owner. Pass no `--custom-trusted-root`: a
root that came with the assets certifies whatever identity its maker chose,
the exact one included. Give no flag but these: `--repo` (`-R`),
`--cert-identity`, `--bundle` (`-b`), `--deny-self-hosted-runners`,
`--predicate-type`, `--source-ref`, `--source-digest`, `--signer-digest`,
`--digest-alg` (`-d`), `--format`, `--jq`, `--template`, `--limit` (`-L`) and
`--no-public-good`, each of which narrows the check or shapes what it prints.
Another, such as `--hostname` or `--cert-oidc-issuer`, may widen what the
exact signer is trusted under. `cargo xtask docs` refuses every flag not on
that list, a regular expression among them, in this book, in `SECURITY.md`
and in the workflows, whether the command is spelled `gh attestation verify`
or `gh at verify`. The release workflow is written to run this check on every
asset before it publishes any, and `cargo xtask pinned-actions` refuses a
release job without it, or without the signature's check, or with either able
to be skipped.

## Reporting a vulnerability

Open a **private security advisory** through the repository's GitHub Security
tab. Do not open a public issue for an unfixed vulnerability.
[`SECURITY.md`](https://github.com/dsamford/engram/blob/main/SECURITY.md) says
what to include, how soon to expect an answer and what is in scope.

## In the source

| What | Where |
|---|---|
| Authenticators, grants, the compiled policy of a session | [`crates/engram-authz/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-authz/src/lib.rs) |
| Statement authorization, `LOGON`, administrative preconditions | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs): `authorize`, `finish_logon`, `run_admin` |
| Refusals at boot, the production profile, weakened defaults | [`crates/engram-server/src/config.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/config.rs): `SecurityConfig::check_bind`, `check_profile`, `weakened` |
| Labels, types and properties below a statement | [`crates/engram-graph/src/access.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/access.rs): `AccessScope`, `WriteScope` |
| The release workflow, its signatures and attestations | [`.github/workflows/release.yml`](https://github.com/dsamford/engram/blob/main/.github/workflows/release.yml) |
| The check on this page's verification commands | [`xtask/src/docs.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/docs.rs): `release_verification` |

## Next

- [Known limits](../known-limits.md): the absences, in one place.
- [Roadmap](../roadmap.md): what is planned.
- [Operations](./operations.md): running the server day to day.
