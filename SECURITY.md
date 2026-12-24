# Security

This is the security policy of Engram: how to report a vulnerability, how to verify a
release, and what you may and may not assume about a server. The detail is in the book's
[Security posture](https://github.com/dsamford/engram/blob/main/docs/book/src/using/security.md)
and the pages it links to.

## Supported versions

Only the latest release is supported. Security fixes go into a new release and are not
backported to older ones, so upgrade to the latest release to get them. Engram is an
open-source project with one maintainer and no fixed release schedule.

## Reporting a vulnerability

Open a **private security advisory** through this repository's GitHub Security tab.
Do not open a public issue for an unfixed vulnerability.

Include what you need to reproduce it: the version or commit, the statement or byte
sequence, and what you observed. A crash is useful even without an analysis.

What to expect:

- **Acknowledgement within 7 days.** If you have not heard back in that time, assume
  the report was lost and send it again.
- **An assessment within 30 days**, saying whether it is accepted, and if so a rough
  severity and intended timeline.
- **No bounty programme.** Credit in the advisory and the changelog if you would like
  it, and none if you would prefer not.

There is no embargo policy and no coordinated-disclosure process yet. If a fix is going
to take longer than you are willing to wait, say so and we will agree a date.

### Scope

**In scope:** the engine, the Cypher implementation, the Bolt protocol handling, the
storage and write-ahead log formats, and the server. In particular, anything an
unauthenticated client can do beyond failing to log in, and anything an authenticated
one can read or change in another tenant. A memory-safety fault is notable: the
workspace denies `unsafe` outside
[three fenced crates](https://github.com/dsamford/engram/blob/main/docs/book/src/using/security-hardening.md#memory-safety).

**Out of scope for now**, because they are documented absences rather than defects:

- Anything a client can do to a server whose configuration file turns authentication
  off.
- Plaintext traffic on a server whose configuration file allows it.
- An authenticated client slowing other tenants with legitimate work within its limits,
  through the memory and the write path tenants share.
- Denial of service through legitimate expensive queries. The row budget bounds one
  query's materialisation; it does not make the engine fair.
- Someone who can write the data files deleting rows or whole files, cutting the
  write-ahead log back or putting an older copy of a file in its place. Nothing inside a
  data directory can prove it is the newest copy; the audit trail, with its beacons kept
  where the data's writer cannot reach them, is the evidence.

## Verifying a release

**No release has been signed or attested yet**, 0.2.1 included: the release
workflow is written and has never run. From the first release it builds, each
release will publish a CycloneDX SBOM beside its binaries, and every asset will
be signed keylessly with Sigstore, and given a build-provenance attestation, by
that workflow. Verify an asset before running it,
against the exact identity of the workflow that signed it:

```sh
cosign verify-blob <asset> --bundle <asset>.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/dsamford/engram/.github/workflows/release.yml@refs/tags/<tag>
```

Type the command from this page. Releases are built, signed and tagged in
`dsamford/engram` and nowhere else, so the identity names it; `<tag>` is the
tag of the release you downloaded, such as `v0.3.0`, as you knew it before you
downloaded anything. Take neither the command nor the tag from anything that
came with the assets, and run no command or script that did. Whoever could
replace an asset could replace a file beside it too, and a check they wrote
would report whatever they liked. The release workflow is written to run this
same command on every asset before it publishes any, and to publish no script
of its own.

Never use a regular expression for the identity. A pattern that matches the
workflow's path also matches a workflow of that name in any other repository,
and anyone can make one of those sign an asset.

Then check the asset's build-provenance attestation, which records the
repository, workflow, commit and run that built it, with the GitHub CLI,
logged in to GitHub:

```sh
gh attestation verify <asset> \
  --repo dsamford/engram \
  --cert-identity https://github.com/dsamford/engram/.github/workflows/release.yml@refs/tags/<tag>
```

Fill in `<tag>` as for cosign. Name the signer with `--cert-identity`, which
must match exactly: `--signer-workflow` matches as a prefix, so it passes that
workflow at another ref, a branch included; `--signer-repo` accepts any
workflow of the repository, `--owner` any repository of the owner, and
`--custom-trusted-root` trusts whatever root it is handed.

## Posture

What a server does by default:

- **Clients authenticate.** A server refuses every `LOGON` until its configuration file
  names local accounts, client certificates or an OpenID Connect issuer. A session is
  bound at `LOGON` to a realm (a tenant) the identity belongs to, never to the one its
  `HELLO` claimed. Each statement is authorized by what it does.
  [Access](https://github.com/dsamford/engram/blob/main/docs/book/src/using/security-access.md)
- **A server bound off loopback refuses to start** in plaintext, with authentication off,
  or with no audit trail, unless its configuration file allows it by name. Every weakened
  default is reported at every boot and on the audit trail.
  [Deploying securely](https://github.com/dsamford/engram/blob/main/docs/book/src/using/security-deployment.md)
- **Administration needs TLS and a step-up**: a second factor, or a certificate from an
  administrative authority. Plaintext from loopback administers only under
  `profile = "development"`. Duties are split between built-in roles, none of which reads
  tenant data. What cannot be undone, or opens a realm to a whole organisation, waits for a
  second administrator.
  [Administration](https://github.com/dsamford/engram/blob/main/docs/book/src/using/administration.md)
- **Security events are audited** on a sealed, hash-chained trail. Under the default
  `full_policy`, logins and their outcomes, denials and administrative statements are
  recorded before the client hears the answer, and an administrative change runs only once
  its record is on disk. Refusals repeated within a minute are counted into one record.
  [The audit trail](https://github.com/dsamford/engram/blob/main/docs/book/src/using/security-audit.md)
- **Data files are encrypted at rest** in a new data directory, under a key per tenant and
  namespace. Where the unlock material is kept away from the data, someone who can write the
  files but holds no key cannot make the server accept a value, a row, an index or a grant it
  did not write. **A default install keeps that material beside the data**, so there the same
  person holds the keys too. Chosen properties can be encrypted
  again under keys of their own.
  [Encryption](https://github.com/dsamford/engram/blob/main/docs/book/src/using/encryption.md)
- **Tenants are kept apart and rate-limited.** Each identity, and each tenant once there are
  two, is held to limits and shares, and refused with a time to retry rather than made to wait.
  [Tenancy and limits](https://github.com/dsamford/engram/blob/main/docs/book/src/using/security-tenancy.md)
- **Hostile bytes are bounded** before and after login. The Bolt handshake, message, value and
  logon decoders and the token claims reader have
  [fuzz targets](https://github.com/dsamford/engram/tree/main/fuzz/fuzz_targets). TLS and HTTP
  parsing have none here.
  [Hardening](https://github.com/dsamford/engram/blob/main/docs/book/src/using/security-hardening.md)

`profile = "production"` in the configuration file refuses to run with most of what weakens
these.

## What you must not assume

- **That a stolen disk is safe.** A default install keeps its unlock material on the data's
  disk: with no `[keys]`, the keystore and its unlock file are generated beside the data
  directory, so a stolen disk carries both. Use split unlock, a passphrase, OpenBao or an
  unlock file on another volume.
- **That a running server hides anything from its host.** Root on the server reads
  everything: the keys are in its memory.
- **That encryption hides the graph's shape.** A copy of the files shows which ids exist and
  connect.
- **That a start notices damage.** A server whose log is damaged in the middle, or whose paged
  directory has lost a segment file, starts with less data and may not say so.
  [Durability](https://github.com/dsamford/engram/blob/main/docs/book/src/using/durability.md#what-a-start-refuses) says how to check first.
- **That a copy of the keys may be served beside the original.** Two servers holding one key
  table can seal different values under one key and nonce, which exposes both. For a restore,
  leave `keystore.table.ledger` out of the copy:
  [how to copy the keys](https://github.com/dsamford/engram/blob/main/docs/book/src/using/encryption-restore.md#copy-the-keys-for-a-restored-or-copied-directory).
- **That a grant on one label limits which labels a role can attach.** A role with `WRITE` on
  one label may add any label it is not denied, including ones it was never granted.
  [Writes](https://github.com/dsamford/engram/blob/main/docs/book/src/using/administration-grants.md#writes)
- **That grants below the graph stop a hostile user.** A session that sees only part of a graph
  can use `EXPLAIN`, `PROFILE` and some error texts to test guesses about values hidden from it,
  and a plan tells it more about the whole graph. Give such users a graph of their own.
  [Detail](https://github.com/dsamford/engram/blob/main/docs/book/src/known-limits-access.md#what-a-plan-reveals)
- **That tenants cannot affect each other.** Memory is divided between tenants only in part,
  and no tenant has a pool of its own. Tenants share one process, one store and its write path.
  Keep the server inside a network boundary you control.
- **That a destroyed key is gone from backups.** A backup of the keys taken before a shred still
  opens what the shred destroyed.
- **That dual control means two people.** It compares subjects: one person holding two identities
  with different subjects counts as two.
- **That the audit trail cannot be cut.** A beacon file cut back with the chain to match is not
  caught. Keep the beacons where the chain's writer cannot reach them.
- **That a release is signed.** None is yet, as above.
- **That an embedded database is secured.** One opened through the library or the C API
  authenticates nobody unless the program opens it with security on. It is not served over Bolt
  unless the program says so.
- **That the cryptography is FIPS-validated.** `ring` is the only backend and is not.

[Known limits](https://github.com/dsamford/engram/blob/main/docs/book/src/known-limits.md#security)
is the full list.
