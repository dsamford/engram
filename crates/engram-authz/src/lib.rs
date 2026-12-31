//! Identity and authorization (security milestone §4.3–§4.7).
//!
//! - [`identity`] — who is asking: [`Principal`], the [`Credentials`] that
//!   prove one, and a verified [`PeerCert`] as data.
//! - [`authn`] — [`Authenticator`]s: local argon2id accounts (bootstrap and
//!   emergency administration only), certificate bindings, and the chain that
//!   dispatches between them. OIDC arrives as an adapter crate implementing
//!   the same trait.
//! - [`model`] — resources × actions × effects, the closed condition grammar,
//!   the six built-in roles, and the enforcement matrix ([`ENFORCEMENT`]):
//!   which grants this release enforces, and so which it takes at all.
//! - [`policy`] — the catalogue's [`PolicySnapshot`] and the per-session
//!   [`SessionPolicy`] compiled from it at LOGON.
//! - [`throttle`] — failed-login backoff, the unauthenticated-connection gate,
//!   and the token bucket.
//! - [`catalogue`] — the rows administrative statements persist, and dual
//!   control's pending requests.
//!
//! # Absence is a denial
//!
//! A question nothing grants is answered no. An explicit deny beats every
//! allow. A deny whose condition cannot be evaluated for a principal — the
//! attribute is missing — APPLIES, and an allow in the same position does not,
//! so a missing attribute is never a way out from under a deny.
//!
//! # Administration is not a skeleton key
//!
//! The built-in roles — `server_admin`, `security_admin`, `key_admin`,
//! `tenant_admin:<realm>`, `auditor` — can, between them, manage
//! configuration, sessions, namespaces, roles, grants, organisation bindings
//! and keys, and read and export the audit chain, each holding only its own
//! share of that list. **None of them can:**
//!
//! - read or write any realm's data: no built-in role carries a data grant,
//!   [`PolicySnapshot::grant`] refuses to give one a data grant, and a grant on
//!   the server scope covers no realm ([`model::Resource::covers`]);
//! - reach a realm the principal does not belong to — [`SessionPolicy::decide`]
//!   refuses tenant data outside the principal's realms before it consults a
//!   single grant, and the store's `TenantSession` refuses on the realm
//!   comparison knowing nothing about roles: two layers, the lower unaware of
//!   the upper;
//! - write a protected KIND — the store's range check has no privileged
//!   caller;
//! - mint a second system-write capability, or disable, truncate or reorder
//!   the audit chain.
//!
//! **There is no break-glass read of tenant data.** Enterprise systems often
//! have one; here it would be the skeleton key the paragraphs above exist to
//! prevent. The emergency path is a time-boxed grant inside the tenant's
//! realm, given by that realm's `tenant_admin`, audited like any other.
//!
//! No clock, no thread, no network: time is an argument everywhere.

#![forbid(unsafe_code)]

pub mod authn;
pub mod catalogue;
pub mod identity;
pub mod limit;
pub mod model;
pub mod policy;
pub mod throttle;

pub use authn::{
    AuthError, Authenticator, BOOTSTRAP_PRINCIPAL, BOOTSTRAP_TOKEN_PREFIX, BootstrapAuthenticator,
    BootstrapToken,
    CertBinding, CertMatch, CertificateAuthenticator, ChainAuthenticator, LocalAccount,
    LocalAuthenticator, Lockout, certificate_claim, claimed_identity, hash_password, is_certificate_claim,
    is_issued_claim, issued_claim,
};
pub use catalogue::{
    AUTHZ_NS, ApprovalError, CATALOGUE_KINDS, CatalogueError, CatalogueRow, MAX_COLUMN_GENERATIONS, MAX_RESEAL_GENERATIONS,
    PendingRequest, RequestOp, is_later_right, passed_over_identity, right_number,
};
pub use identity::{AuthMethod, CertSerial, Credentials, OwnedCredentials, PeerCert, Principal, PrincipalParts};
pub use model::{
    Action, AdminRight, AttrPredicate, BuiltinRole, ENFORCEMENT, Effect, Enforcement, Grant, GrantError, MAX_CONDITION_VALUES,
    MAX_POLICY_STRING, Resource, ResourceKind, SYSTEM_REALM, Truth, Unenforced, enforcement, not_enforced,
};
pub use policy::{
    ColumnPhase, ColumnReseal, CompileError, Decision, Denial, EncryptedColumn, GraphColumns, LabelAccess, MAX_ROLE_NAME, PolicyError, PolicySnapshot, PropFilter, ReadScope, ResealPhase,
    RoleDef, RoleKey, SessionPolicy, Standing, Validity, WriteScope, shared_read,
};
pub use limit::{
    ConnectionCaps, ConnectionHold, ConnectionRefusal, LimitConfig, LimitSeam, Limited, Limiter, RealmsServed, Refusal,
    Ticket,
};
pub use throttle::{
    GateRefusal, LoginThrottle, SourceGate, ThrottleConfig, TokenBucket, forwarded_label, forwarded_source,
    is_uncounted_source, recorded_source, source_prefix, uncounted_source,
};

use engram_observe::{Canary, Gate, Registration, Subsystem};

/// Authorization, as a registered subsystem.
pub struct AuthzSeam;

impl Subsystem for AuthzSeam {
    const NAME: &'static str = "authz";

    fn register() -> Registration {
        Registration::new()
            .crash_point("authz.between_deciding_a_failure_and_publishing_it")
            .sometimes("authz.explicit deny overrode an allow")
            .sometimes("authz.a grant past its expiry was skipped")
            .sometimes("authz.a conditioned allow admitted a principal it matched")
            .sometimes("authz.a conditioned deny applied to a principal it could not decide")
            .sometimes("authz.a principal with an attribute past its bound compiled no policy")
            .sometimes("authz.a role confined to another realm was not honoured")
            .sometimes("authz.a server administrator's session took no tenant data from a role it holds")
            .sometimes("authz.local account locked")
            .sometimes("authz.a verified certificate matched no binding")
            .sometimes("authz.login throttled")
            .sometimes("authz.a throttle entry was evicted at its cap")
            .sometimes("authz.pre-auth connection refused at the total cap")
            .sometimes("authz.pre-auth connection refused at a source's share")
            .sometimes("authz.a request in a shredded realm was refused")
            .sometimes("authz.a shared corpus was decided by its grants, outside the principal's realms")
            .sometimes("authz.a bootstrap token was consumed")
            .sometimes("authz.an expired bootstrap token was refused")
            .sometimes("authz.an organisation's binding moved under a principal of it")
            .counter("authz.policies compiled")
            .counter("authz.unknown role names ignored")
            .counter("authz.a binding of the follower role was refused")
            .counter("authz.a binding of the follower role was not honoured")
            .counter("authz.requests in a dropped namespace refused")
            .counter("authz.logins")
            .counter("authz.login failures")
            .gate(
                Gate::new(
                    "absence is a denial",
                    Canary::new("g2-absence-of-a-grant-is-an-allow"),
                ),
            )
            .gate(
                Gate::new(
                    "an explicit deny beats every allow, and a deny on a missing attribute applies",
                    Canary::new("g2-an-allow-is-consulted-before-a-deny"),
                )
                .and_canary(Canary::new("g2-a-deny-a-principal-cannot-decide-passes-it-over")),
            )
            .gate(
                Gate::new(
                    "a condition is decided on a principal's whole attributes, or the principal compiles no policy",
                    Canary::new("g2-an-attribute-past-its-bound-compiles-a-policy"),
                ),
            )
            .gate(
                Gate::new(
                    "administration is not a cross-realm read",
                    Canary::new("g2-the-server-scope-covers-a-realm"),
                )
                .and_canary(Canary::new("g2-a-built-in-role-takes-a-data-grant"))
                .and_canary(Canary::new("g2-a-server-administrator-takes-tenant-data-from-a-role")),
            )
            .gate(
                Gate::new(
                    "a shredded realm is refused to every session and can be granted nothing",
                    Canary::new("d3-a-shredded-realm-is-decided-as-any-realm"),
                ),
            )
            .gate(
                Gate::new(
                    "an irreversible request is approved by a second principal, never its requester under any issuer",
                    Canary::new("d3-a-requester-approves-itself-from-another-issuer"),
                ),
            )
            .gate(
                Gate::new(
                    "a corrupt catalogue row is refused, never half-applied",
                    Canary::new("d3-a-catalogue-row-with-trailing-bytes-decodes"),
                ),
            )
            .gate(
                Gate::new(
                    "every catalogue row decodes to the fact it was written as",
                    Canary::new("d3-a-drop-namespace-request-decodes-its-namespace-first"),
                ),
            )
            .gate(
                Gate::new(
                    "failed logins back off, and a lockout cannot be torn",
                    Canary::new("d3-a-success-clears-its-sources-backoff"),
                )
                .and_canary(Canary::new("d3-a-failures-count-is-published-before-its-time")),
            )
            .gate(
                Gate::new(
                    "a certificate under a strong binding is taken only from an administrative authority its \
                     chain verified to",
                    Canary::new("d3-a-workload-certificate-steps-up-under-a-strong-binding"),
                ),
            )
    }
}
