//! OpenBao, as a first-class integration (security milestone §6.1–§6.2).
//!
//! The built-in keystore and OpenBao are two custodians of one key
//! architecture, not two designs. Tenant keys are random and wrapped either
//! way; what differs is who holds the root key and performs the unwrap. This
//! crate is the OpenBao side of that single trait:
//!
//! - [`transit`] — [`TransitCustodian`]: tenant keys wrapped by OpenBao
//!   Transit, so the root key never lands on the node. A realm may be bound to
//!   a Transit key its customer holds in their own OpenBao, and the customer
//!   can revoke this server's access at any moment.
//! - [`client`] — [`BaoClient`]: authentication by token, AppRole or
//!   Kubernetes, renewal on a thread of its own, verified TLS, and KV reads
//!   for `bao:` secret references.
//! - [`pki`] — server certificates signed by OpenBao PKI from a CSR whose key
//!   never leaves the process.
//!
//! **Fail closed, and never as a shred.** Every failure to reach OpenBao, and
//! every refusal it gives for access, is `KeyError::Unavailable`: cached realms
//! keep reading, uncached ones refuse, writes refuse, and no path falls back
//! to plaintext. Only the key table's own tombstone is a destroyed key — a
//! network blip that read as a shred would delete a tenant.
//!
//! This is an adapter: it reads clocks, spawns the renewal thread and opens
//! sockets. No engine crate depends on it, and the simulation never links it.

#![forbid(unsafe_code)]
// An adapter crate owns its clock and its threads (see the manifest); the
// determinism lints are for the engine, which this crate is not part of.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

pub mod client;
pub mod pki;
pub mod transit;

pub use client::{BaoAuth, BaoClient, BaoError, BaoSettings, SecretId};
pub use pki::{CertRequest, IssuedCert, issue};
pub use transit::{TransitCustodian, TransitKey};

use engram_observe::{Canary, Gate, Registration, Subsystem};

/// OpenBao, as a registered subsystem.
pub struct BaoSeam;

impl Subsystem for BaoSeam {
    const NAME: &'static str = "bao";

    fn register() -> Registration {
        Registration::new()
            .crash_point("bao.between_encrypt_and_return")
            .sometimes("bao.a token was renewed")
            .sometimes("bao.a login was repeated when renewal was not possible")
            .sometimes("bao.a denied request logged in again and was retried")
            .sometimes("bao.a denied request's login again failed, and the request was named")
            .sometimes("bao.a transit call was unavailable")
            .sometimes("bao.a realm's transit key was deleted with its shred")
            .sometimes("bao.a namespace's transit key was deleted with its drop")
            .sometimes("bao.a certificate was signed from a local key")
            .counter("bao.logins")
            .counter("bao.logins failed")
            .counter("bao.token renewals")
            .counter("bao.keys wrapped")
            .counter("bao.keys unwrapped")
            .counter("bao.transit keys deleted")
            .counter("bao.transit keys found already deleted")
            .counter("bao.certificates signed")
            .counter("bao.kv check-and-set writes")
            .counter("bao.kv secrets read deleted, their version kept")
            .gate(
                Gate::new(
                    "an unreachable or refusing OpenBao is unavailable, never a destroyed key",
                    Canary::new("d3-a-refused-decrypt-reads-as-a-destroyed-key"),
                ),
            )
            .gate(
                Gate::new(
                    "a wrapping moved to another key identity does not unwrap",
                    Canary::new("d3-a-transit-wrapping-carries-no-binding"),
                ),
            )
            .gate(
                Gate::new(
                    "trust in OpenBao is configured, never assumed",
                    Canary::new("d3-plain-http-to-openbao-is-taken-off-loopback"),
                ),
            )
            .gate(
                Gate::new(
                    "a client is sent to the host its address names and to no other: by no user's name taken for it, no \
                     proxy where it is this machine, and no redirect",
                    Canary::new("d3-an-address-names-a-user"),
                )
                .and_canary(Canary::new("d3-this-machine-is-what-a-host-begins-with"))
                .and_canary(Canary::new("d3-an-openbao-on-this-machine-is-asked-by-a-proxy"))
                .and_canary(Canary::new("d3-openbaos-redirect-is-followed"))
                .and_canary(Canary::new("d3-localhost-is-where-a-resolver-says"))
                .and_canary(Canary::new("d3-localhost-at-its-other-address-is-not-reached"))
                .and_canary(Canary::new("d3-openbao-is-told-another-host-than-its-own")),
            )
            .gate(
                Gate::new(
                    "a certificate's private key never leaves the process",
                    Canary::new("d3-a-certificate-is-issued-by-openbao"),
                ),
            )
    }
}
