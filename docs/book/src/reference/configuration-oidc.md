# Single sign-on settings

`[[oidc.issuer]]` lets clients log on with bearer tokens from an OpenID Connect
identity provider. Declare one table for each provider.

```toml
[[oidc.issuer]]
issuer     = "https://auth.example.com"
audiences  = ["312345678901234567"]   # Zitadel: the project id
admin_orgs = ["298765432109876543"]   # the operator's organisation
```

A driver sends `LOGON` with the scheme `"bearer"` and the access token as its
credentials. The server verifies the token's signature against the keys the
provider publishes, and checks its issuer, its audience and its validity period.
The default claim names are Zitadel's. Any provider that signs JWT access tokens
works.

```mermaid
sequenceDiagram
  participant C as Client
  participant S as Server
  participant P as Identity provider
  C->>S: LOGON, bearer token
  S->>P: signing keys, if not cached
  S->>S: check signature, iss, aud, exp
  opt introspection configured
    S->>P: is the token active?
  end
  S->>S: organisation to realm, roles
  S-->>C: session bound, or refused
```

## `[[oidc.issuer]]` — single sign-on

URLs must be `https`, or `http` to this machine (`localhost`, `127.x.x.x` or `[::1]`), without a user or password in them. No
redirect is followed: if the discovery document or the key set is behind one, name its place with `jwks_uri`.

| key | type | default | effect |
|---|---|---|---|
| `issuer` | URL | required | the issuer, exactly as tokens name it, at most 4,096 bytes. A token naming any other issuer is refused |
| `audiences` | list of strings | required | a token must name at least one of these in `aud`. An empty list refuses the boot, because every token the provider signs, for anyone, would then do |
| `jwks_uri` | URL | from the issuer's discovery document | where the signing keys are published |
| `ca` | path | none | a PEM file of authorities trusted for this issuer's HTTPS, and for no other issuer's |
| `system_roots` | bool | `true` | also trust the platform's certificate store for this issuer. With `false` and no `ca`, an `https` issuer has nothing to be verified against, and is refused at boot |
| `algorithms` | list | `["RS256", "ES256", "EdDSA"]` | the signature algorithms accepted, from `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384` and `EdDSA`. Any other name refuses the boot, the shared-secret algorithms (`HS256` and the rest) among them |
| `org_claim` | string | `urn:zitadel:iam:user:resourceowner:id` | the claim naming the token's organisation |
| `roles_claim` | string | each audience's own claim, `urn:zitadel:iam:org:project:<audience>:roles` | the claim carrying role keys, each mapped to the organisations that granted it. See [Roles](#where-a-tokens-roles-come-from) |
| `metadata_claim` | string | `urn:zitadel:iam:user:metadata` | base64 values taken as attributes for [grant conditions](../using/administration-grants.md#the-statements): at most 32, each name at most 64 bytes and each value at most 256. Anything beyond is not taken, and the login's audit record counts it. A condition on an attribute not taken holds for no grant and for every deny |
| `strong_amr` | list | `["mfa", "otp", "u2f", "user", "hwk"]` | an `amr` entry among these makes the login a step-up |
| `strong_acr` | list | `[]` | an `acr` among these does too |
| `leeway_secs` | seconds | `30` | clock skew tolerated on `exp` and `nbf` |
| `admin_orgs` | list of strings | `[]` | the organisations whose tokens may carry the server roles |
| `introspection` | table | none | ask the provider whether each token is still active. See [below](#introspection--asking-whether-a-token-is-still-active) |

### `introspection` — asking whether a token is still active

```toml
[oidc.issuer.introspection]
endpoint      = "https://auth.example.com/oauth/v2/introspect"
client_id     = "engram"
client_secret = "file:/run/secrets/engram-oidc"
```

| key | type | default | effect |
|---|---|---|---|
| `endpoint` | URL | required | the provider's RFC 7662 introspection endpoint |
| `client_id` | string | required | the client the server introspects as |
| `client_secret` | reference | required | its secret. `env:` is a **weakened default**, refused under [`"production"`](./configuration-profiles.md#profile) |
| `cache_secs` | seconds | `60` | how long an answer is kept. `0` is taken as `1` |

A token the provider has revoked then stops working within `cache_secs`, not at
its expiry. Introspection **fails closed**: if the provider cannot be reached, or
answers anything but an active token, the login is refused.

## The server decides the realm

A token names its organisation. Its realm is the one
[`BIND ORG`](../using/administration-roles.md#organisations) bound that organisation
to. The claim is never read as a realm number. An organisation nobody bound
belongs to no realm, so its tokens log on to nothing.

## Where a token's roles come from

**Only roles granted in the token's own organisation are taken.** The roles claim
maps each role key to the organisations that granted it, so a role one tenant
granted cannot be carried into another. Each role is scoped to the organisation's
realm: `reader` in an organisation bound to realm 7 is the role `reader:7`, and
`tenant_admin` is `tenant_admin:7`. That tenant's administrator defines what
`reader:7` may do.

**Only this server's projects are read.** Zitadel puts a project's roles under
the project's own claim, `urn:zitadel:iam:org:project:<project id>:roles`. By
default the server reads that claim for each project in `audiences` that the
token names in `aud`, and no other. A client asks for it with two scopes:

```text
urn:zitadel:iam:org:projects:roles
urn:zitadel:iam:org:project:id:<project id>:aud
```

Setting `roles_claim` names one claim to read instead, whatever the token's
audience.

> **Warning.** Don't set `roles_claim` to Zitadel's generic claim,
> `urn:zitadel:iam:org:project:roles`, unless you control every project in the
> instance. It holds the roles of the project whose client asked for the token,
> and a client of any project can put this server's project in `aud`. That other
> project's role keys, `tenant_admin` among them, would then apply here. A
> machine user's token from the jwt-bearer grant carries no roles under it at all.

**Server roles come only from `admin_orgs`.** `security_admin`, `key_admin`,
`server_admin` and `auditor` are honoured only when the token's organisation is
listed there, and ignored anywhere else. A session holding one takes no tenant
data from its other roles. See
[Administration](../using/administration-roles.md#the-built-in-roles).

## A subject is at most 4,096 bytes

That is the longest name the security catalogue keeps. A longer subject could log
on and never be erased, so a verified token whose `sub` is longer is refused at
`LOGON` with `Neo.ClientError.Security.Unauthorized` ("the token's subject is
longer than this server keeps"). OpenID Connect caps `sub` at 255 characters.

## A token's lifetime is its revocation latency

Without introspection, a verified token is honoured until it expires. One valid
for longer than [`max_token_lifetime_secs`](./configuration-auth.md#auth), an hour
by default, is refused. Zitadel's default access token lives 12 hours, so either
shorten it in Zitadel or raise the maximum knowing what it costs.

[`REVOKE SESSIONS`](../using/administration-roles.md#sessions) refuses every token
issued before it, however long it has left, and every token with no `iat` claim.

## When the provider is slow or down

- **Signing keys are cached for an hour.** A token signed with a key the cache
  does not hold forces a refetch, at most once a minute, so made-up key ids
  cannot turn the server into a request amplifier. A failed fetch keeps the keys
  already held.
- **A failing provider is asked on a backoff.** A request waits at most ten
  seconds. After a failure the provider is not asked again for a second, then
  two, doubling up to a minute, and one request for its keys is out at a time. An
  introspection answer that takes longer than two seconds is used, and counts as
  a failure.
- **Logins the cached keys verify go on working**, unless `introspection` is
  configured and has no recent answer for the token. One that needs what the
  provider has not given is refused at once with
  `Neo.TransientError.Security.AuthProviderFailed`, which drivers retry. Its
  `retry_after_ms` is what is left of the backoff. For a key whose
  once-a-minute refetch failed it is what is left of that minute, if that ends
  later. While a request is still out it is one second, which is a wait and not a
  promise.
- **Provider requests never take every login thread.** At most one fewer than the
  [authentication threads](./cli-resources.md#logins) are out at once, over every
  issuer and both endpoints: one, with the default of two. A password or
  certificate login still finds a thread. With `--auth-threads 1` one request can
  hold the only thread.

## In the source

| What | Where |
|---|---|
| The keys and defaults | [`crates/engram-server/src/config.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/config.rs): `FileIssuer`, `FileIntrospection` |
| Claim names, step-up defaults, limits | [`crates/engram-oidc/src/claims.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-oidc/src/claims.rs): `ClaimNames`, `StepUp::zitadel`, `MAX_ATTRS` |
| Key cache, backoff, introspection | [`crates/engram-oidc/src/authenticator.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-oidc/src/authenticator.rs): `KEYS_MAX_AGE`, `FORCED_REFETCH`, `RETRY_MAX` |
| Tests | [`crates/engram-server/tests/single_sign_on_against_zitadel.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/single_sign_on_against_zitadel.rs) |
