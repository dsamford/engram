//! OpenID Connect (security milestone §4.3): single sign-on through an
//! identity provider — Zitadel first-class — as one more `Authenticator`.
//!
//! - [`authenticator`] — [`OidcAuthenticator`]: a bearer token verified
//!   against an issuer allow-list and that issuer's keys, with the algorithm,
//!   audience, expiry and not-before checked, and optionally introspected.
//! - [`claims`] — what the verified claims become: the organisation (whose
//!   realm the SERVER decides, through `BIND ORG`), the roles granted in THAT
//!   organisation and no other — in a project the issuer is configured with
//!   as an audience, under that project's own claim, unless the operator
//!   names one claim to read — metadata as attributes, and the step-up an
//!   administrative statement needs, from `amr` or `acr`. A role key becomes a
//!   role of the organisation's realm — `reader` in realm 7 is `reader:7` —
//!   and the built-in server roles come from a token only for an organisation
//!   the operator names.
//!
//! The client is told one thing for every failure — "authentication failed"
//! — and the audit record gets the reason; a provider that could not be
//! asked is the one exception, refused as transient so a driver retries.
//! A provider that is down is asked once per backoff, never once per LOGON.
//!
//! An adapter, like `engram-bao`: it owns a clock and the network. No engine
//! crate depends on it, and the simulation never links it.

#![forbid(unsafe_code)]
// An adapter crate owns its clock (key-set ages, introspection caching) and
// its network; the determinism lints are for the engine.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

pub mod authenticator;
pub mod claims;

pub use authenticator::{
    Clock, FORCED_REFETCH, Introspection, IssuerSettings, KEYS_MAX_AGE, OidcAuthenticator, OrgRealm, REQUESTS_AT_ONCE,
    RETRY_FIRST, RETRY_MAX, SLOW_ANSWER, Trust, scope_roles,
};
pub use claims::{ClaimNames, Mapped, StepUp, project_roles_claim};
pub use jsonwebtoken::Algorithm;

use engram_observe::{Canary, Gate, Registration, Subsystem};

/// OpenID Connect, as a registered subsystem.
pub struct OidcSeam;

impl Subsystem for OidcSeam {
    const NAME: &'static str = "oidc";

    fn register() -> Registration {
        Registration::new()
            // A token verified and not yet a principal: nothing is published
            // between the two, so a crash there leaves no session behind.
            .crash_point("oidc.between_verifying_and_mapping")
            .sometimes("oidc.a token from an issuer nobody configured was refused")
            .sometimes("oidc.a token signed with an algorithm not allowed was refused")
            .sometimes("oidc.an unknown key id did not force a second fetch")
            .sometimes("oidc.a role granted in another organisation was not taken")
            .sometimes("oidc.an inactive token was refused on introspection")
            .sometimes("oidc.a server role from a tenant's organisation was not taken")
            .sometimes("oidc.a key set fetch was not made while one was out or its backoff ran")
            .sometimes("oidc.introspection was not asked during its backoff")
            .sometimes("oidc.a token was refused as unavailable while its provider is")
            .sometimes("oidc.a provider request was not made while the most at once were out")
            .sometimes("oidc.a slow introspection answer was counted as a failure")
            .counter("oidc.tokens verified")
            .counter("oidc.tokens refused")
            .counter("oidc.key sets fetched")
            .counter("oidc.key set fetches failed")
            .counter("oidc.provider failures told the operator")
            .counter("oidc.introspection calls failed")
            .counter("oidc.metadata entries not taken")
            .counter("oidc.key set fetches not made while the provider is unavailable")
            .counter("oidc.tokens refused while their provider is unavailable")
            .counter("oidc.provider requests not made while the most at once were out")
            .counter("oidc.introspection answers slower than allowed")
            .counter("oidc.tokens refused for a subject longer than the catalogue keeps")
            .gate(
                Gate::new(
                    "a token is verified only by an issuer this server trusts, with an algorithm it allows",
                    Canary::new("d3-a-token-of-an-untrusted-issuer-is-verified-by-a-trusted-one"),
                )
                .and_canary(Canary::new("d3-an-issuer-may-allow-a-shared-secret-algorithm")),
            )
            .gate(
                Gate::new(
                    "a role granted in another organisation is never taken, and a tenant's token confers no server role",
                    Canary::new("d3-a-role-of-another-organisation-is-taken"),
                )
                .and_canary(Canary::new("d3-a-tenants-token-confers-a-server-role")),
            )
            .gate(
                Gate::new(
                    "an unknown key id cannot make this server a request amplifier",
                    Canary::new("d3-every-unknown-key-id-forces-a-fetch"),
                ),
            )
            .gate(
                Gate::new(
                    "a provider that is down is asked once per backoff, one key-set fetch at a time, and a LOGON naming it is refused at once",
                    Canary::new("g4-a-failed-fetch-records-no-backoff"),
                )
                .and_canary(Canary::new("g4-a-key-set-fetch-out-claims-nothing"))
                .and_canary(Canary::new("g4-a-call-that-never-claimed-the-place-frees-it")),
            )
            .gate(
                Gate::new(
                    "fewer requests to the identity providers are out at once than there are threads verifying credentials",
                    Canary::new("g4-provider-requests-at-once-are-not-limited"),
                )
                .and_canary(Canary::new("g4-a-slow-introspection-answer-is-a-success")),
            )
            .gate(
                Gate::new(
                    "an identity provider is asked at its own address and nowhere else: by no proxy where it is this \
                     machine, and no redirect",
                    Canary::new("d3-an-identity-provider-on-this-machine-is-asked-by-a-proxy"),
                )
                .and_canary(Canary::new("d3-an-identity-providers-redirect-is-followed"))
                .and_canary(Canary::new("d3-an-identity-provider-is-told-another-host-than-its-own")),
            )
            .gate(
                Gate::new(
                    "introspection fails closed",
                    Canary::new("d3-an-unreachable-introspection-endpoint-says-active"),
                ),
            )
    }
}
