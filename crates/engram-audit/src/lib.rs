//! The audit chain (security milestone §5.1).
//!
//! **A separate commit log, not a KIND and not the data WAL.** A hash chain
//! added later cannot attest to history predating it, so the audit chain is
//! continuous from boot; interleaved with data commits, its continuity would
//! depend on rotation, compaction and truncation — three operations whose
//! purpose is to discard history. Each entry is an `engram-log` entry: a
//! plaintext routing header — the acting realm, [`AUDIT_NS`], the event
//! class as its KIND, a partition keyed on the actor's random pseudonym — and
//! a payload SEALED under the instance audit key.
//!
//! - **Verification never needs a key.** The chain hashes the sealed payloads
//!   as they stand, so an auditor verifies every entry without being able to
//!   read one.
//! - **Truncation is detectable, by a beacon.** A prefix of a valid chain is
//!   valid; [`Beacon`]s — `(len, head)`, MACed under the audit key — are
//!   published to a separate store at the chain's creation, by the sync
//!   that makes each `beacon_every` records durable, on the server's clock
//!   while the chain advances, and when the server stops. Discovery never rewinds, and
//!   [`AuditLog::check_beacon`] finds a chain shorter than, or different
//!   from, what was attested, attested by a beacon the key did not write, or
//!   attested by an older beacon put back at the end of the store. A store
//!   cut back to an earlier beacon, with the chain cut to match, is beyond
//!   it: the store belongs where the chain's writer cannot rewrite it.
//! - **A damaged chain is refused, never truncated.** The chain opens in the
//!   log's strict mode: only a torn final record is discarded, and a record
//!   that fails with more of the chain after it refuses the open, changing no
//!   byte. [`AuditLog::quarantine`] is the operator's explicit, recorded way
//!   past a refusal.
//! - **A chain file names its own start.** Rotation records itself in a
//!   record it keeps, before it drops the prefix, and a quarantine's first
//!   record names where the new chain resumes; a file that starts anywhere
//!   else refuses the open as a dropped prefix.
//! - **No user data enters a record, structurally** — see [`record`]. This
//!   crate does not depend on the query layer, and `cargo xtask hygiene`
//!   holds it to that.
//! - **Subjects are pseudonymous** — see [`subjects`] — so an erasure request
//!   is honoured without deleting evidence or breaking the chain.
//! - **Retention is per event class, and a legal hold on a realm suspends
//!   it.**
//! - **A tenant shred leaves its audit trail intact and verifiable**: the
//!   audit key is its own, never a tenant's.
//!
//! No clock, no thread, no network: the server owns the audit thread, the
//! durability wait and the exporter.

#![forbid(unsafe_code)]

pub mod export;
pub mod log;
pub mod record;
pub mod subjects;

pub use export::{SubjectExport, json_line, rfc3339, syslog_frame};
pub use log::{
    AUDIT_KEY_REALM, AUDIT_NS, Actor, AuditCipher, AuditError, AuditLog, BEACON_INTERVAL_MS,
    Beacon, BeaconCheck, BeaconStore, ChainReport, ERASURE_FINISHED, ERASURE_MADE_FOR, FileBeacons, KeyRingCipher, MemoryBeacons,
    Quarantine, Retention, Rotation, check_against, open_entry, stored_bytes, verify_chain, verify_file,
};
pub use record::{
    AuditEvent, AuditRecord, Dropped, EventClass, ExportAccess, ImportAccess, PARTY_BYTES, Party, Pseudonym, SchemaName,
    DdlTarget, StatementDigest,
};
pub use subjects::{
    DEFAULT_SUBJECTS_PER_TENANT, GROUP_LOGIN_PARTIES, GROUP_SESSION_SOURCES, Held, LetGo, PARTIES_HELD, PARTY_GROUPS,
    REALM_LOGIN_PARTIES, SOURCE_ISSUER, SubjectRoll, Subjects, SubjectsAtLimit, SubjectsError, TableIndex,
};

use engram_observe::{Canary, Gate, Registration, Subsystem};

/// The audit chain, as a registered subsystem.
pub struct AuditSeam;

impl Subsystem for AuditSeam {
    const NAME: &'static str = "audit";

    fn register() -> Registration {
        Registration::new()
            .crash_point("audit.between_sealing_and_appending")
            .sometimes("audit.a truncated chain was detected by its beacon")
            .sometimes("audit.rotated past retention")
            .sometimes("audit.a legal hold stopped a rotation")
            .sometimes("audit.a subject was erased")
            .counter("audit.records")
            .counter("audit.beacons published")
            .counter("audit.beacons refused as forged")
            .counter("audit.rolled-back beacons refused")
            .counter("audit.broken chains refused")
            .counter("audit.unnamed starts refused")
            .counter("audit.chains quarantined")
            .gate(
                Gate::new(
                    "truncation is detected by the beacon, never by the chain alone",
                    Canary::new("g6-a-truncated-audit-chain-passes-its-beacon"),
                ),
            )
            .gate(
                Gate::new(
                    "verification needs no key, and no payload reaches the chain unsealed",
                    Canary::new("d3-an-audit-record-reaches-the-chain-in-the-clear"),
                ),
            )
            .gate(
                Gate::new(
                    "an erasure leaves the chain verifiable and the subject unresolvable",
                    Canary::new("d3-a-pseudonym-is-derived-from-its-subject"),
                ),
            )
            .gate(
                Gate::new(
                    "a legal hold stops rotation for its realm",
                    Canary::new("d3-a-rotation-passes-over-a-legal-hold"),
                ),
            )
            .gate(
                Gate::new(
                    "a damaged chain is refused and never truncated",
                    Canary::new("g6-a-damaged-audit-chain-is-opened-leniently"),
                )
                .and_canary(Canary::new("g6-an-audit-chain-with-a-dropped-prefix-opens")),
            )
            .gate(
                Gate::new(
                    "a beacon the audit key did not write is never trusted",
                    Canary::new("g6-a-forged-audit-beacon-is-trusted"),
                ),
            )
            .gate(
                Gate::new(
                    "a beacon store rolled back to an older beacon is refused",
                    Canary::new("g6-an-older-audit-beacon-put-back-is-trusted"),
                ),
            )
            .gate(
                Gate::new(
                    "a chain holding records of a format this build cannot read still opens, verifies and rotates",
                    Canary::new("d3-a-record-of-an-unknown-format-refuses-its-chain"),
                ),
            )
            .gate(Gate::new(
                "the trail keeps its sealer, and its nonce stream, across another realm's key change",
                Canary::new("d3-another-realms-key-change-takes-the-trail-a-new-sealer"),
            ))
            .gate(
                Gate::new(
                    "a record names what it acted on: a namespace's drop, its namespace",
                    Canary::new("d3-a-key-record-leaves-out-its-namespace"),
                ),
            )
            .gate(
                // Remediation plan M33 and M34. The trail's writer and its
                // exports are engram-server's (`audit.rs`), proven by its
                // `the_audit_trail`, `the_audit_health_counters_appear_in_the_counters_line`
                // and `every_weakened_default_printed_at_boot_is_in_the_configuration_record`;
                // the executed canaries are in xtask/canaries/audit-health.toml.
                Gate::new(
                    "what the trail lost or was told is on the record: a lazy event dropped is counted into the \
                     next durable record, an export out past its threshold is recorded, the trail's health is on \
                     the counters line, and every weakened default said at boot is on the configuration's record",
                    Canary::new("d3-a-dropped-lazy-event-is-reported-only-at-the-stop"),
                )
                .and_canary(Canary::new("d3-an-export-target-is-never-out"))
                .and_canary(Canary::new("d3-the-counters-line-leaves-out-the-audit-health"))
                .and_canary(Canary::new("d3-a-weakening-said-at-boot-is-left-off-the-record"))
                .and_canary(Canary::new("d3-the-stops-export-waits-on-its-own-write")),
            )
            .gate(
                // The exporters are engram-server's (`audit.rs`), and so are
                // the tests of all but the bound; the executed canaries are
                // in xtask/canaries/audit-exports.toml.
                Gate::new(
                    "a record an export target was not sent is not rotated away within the bound it may take, and \
                     one let go of at the bound is named on the chain, a legal hold's never; a target's position \
                     moves only past what its file holds on the disk, or what stood two seconds with a syslog \
                     collector",
                    Canary::new("d3-l2766-a-rotation-takes-what-an-export-was-not-sent"),
                )
                .and_canary(Canary::new("d3-l2766-unsent-records-have-no-bound"))
                .and_canary(Canary::new("d3-l2766-unsent-records-go-unnamed"))
                .and_canary(Canary::new("d3-l2766-the-bound-passes-over-a-legal-hold"))
                .and_canary(Canary::new("d3-l2766-a-syslog-position-moves-as-its-lines-are-queued"))
                .and_canary(Canary::new("d3-l2766-a-syslog-position-moves-as-its-lines-are-written"))
                .and_canary(Canary::new("d3-l2766-an-exports-position-is-saved-before-its-file"))
                .and_canary(Canary::new("d3-l2766-the-bound-takes-no-heed-of-the-free-disk"))
                .and_canary(Canary::new("d3-l2766-a-syslog-sender-runs-on-past-its-saved-position"))
                .and_canary(Canary::new("d3-l2766-a-quarantine-resumes-where-a-collector-may-be"))
                .and_canary(Canary::new("d3-l2766-a-quarantine-does-not-say-what-it-skipped")),
            )
            .gate(
                // Gate G5 (remediation plan V4, security plan P6). The audit
                // thread is engram-server's (`audit.rs`), proven over the wire
                // by its `n_audited_denials_cost_fewer_than_n_fsyncs`; the
                // executed canaries are in xtask/canaries/v4-audit-fsync-per-batch.toml.
                Gate::new(
                    "audited events share their fsync: the audit thread appends everything queued and syncs the \
                     chain once a batch, and a beacon rides that sync, so one tenant's refusals never hold up \
                     another's durable records at the disk's fsync rate",
                    Canary::new("g5-each-audit-record-is-synced-on-its-own"),
                )
                .and_canary(Canary::new("g5-the-audit-thread-takes-one-record-a-pass"))
                .and_canary(Canary::new("g5-a-beacon-follows-each-audit-record")),
            )
    }
}

#[cfg(test)]
mod tests {
    use engram_observe::register;

    use super::AuditSeam;

    /// V4's rule (remediation plan V4, security plan P6), that audited events
    /// share their fsync, is a gate of the audit subsystem, and the three
    /// executed entries that break it (xtask/canaries/v4-audit-fsync-per-batch.toml)
    /// are that gate's canaries, as KeyRingSeam's gate is V5's (ledger L-1652).
    #[test]
    fn the_audit_seam_declares_that_audited_events_share_their_fsync() {
        let v4 = [
            "g5-each-audit-record-is-synced-on-its-own",
            "g5-the-audit-thread-takes-one-record-a-pass",
            "g5-a-beacon-follows-each-audit-record",
        ];
        let registration = register::<AuditSeam>();
        let declared: Vec<Vec<&str>> = registration
            .gates()
            .iter()
            .map(|g| g.canaries().iter().map(|c| c.name()).collect())
            .collect();
        assert!(
            declared.iter().any(|names| names[..] == v4[..]),
            "no gate of the audit subsystem declares V4's rule, that audited events share their fsync, so its \
             executed entries {v4:?} are the canaries of no gate: {declared:?}"
        );
    }
}
