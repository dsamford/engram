//! An audit record, as read back from the chain, a rotated segment or an
//! export's source. The chain verifies without a key, so a record's bytes are
//! read by whoever verifies it: a corrupt or crafted payload must decode to
//! nothing — never a panic, never a partial record — and whatever does decode
//! must encode back to itself, and so must the same record reporting lazy
//! events dropped before it (remediation plan M34). The same record naming a
//! source and a claimed principal the log has not pseudonymised encodes as
//! the record naming none: a party's name is never written (remediation plan
//! M31) — nor is a DDL record's grantee's (L13), whose target round-trips
//! whole, a grant's condition and expiry with it. The pseudonym table beside
//! it is held to the same rule, its parties as well as its subjects.
//!
//! And the table as a start reads it from disk (ledger L-1824): a segment's
//! frame (L-1614), which may name the segments it takes the place of
//! (L-1738), read without loading it as loading it reads them, and holding
//! what it holds again once written whole as a segment of its own, read
//! alone or after it; a realm's parties' file (L-1737), read only as it was
//! written; and the record of the table's files (L-1741), likewise. Each is
//! sealed under the audit key on disk, so only a holder of that key, or a
//! fault, puts bytes no build writes in front of these decoders: a refusal,
//! never a panic.
#![no_main]

use engram_audit::{AuditEvent, AuditRecord, Dropped, Party, Subjects, TableIndex};
use engram_key::Realm;
use libfuzzer_sys::fuzz_target;

/// The segment an input is loaded as a frame of: a frame written whole may
/// name the segments below it that it takes the place of. The seeds are
/// frames of it (`crates/engram-audit/tests/fuzz_seeds.rs`).
const SEGMENT: u32 = 7;

/// The realm an input is read as the parties' file of, as the seeds' is.
const PARTY_REALM: Realm = Realm(1);

fuzz_target!(|data: &[u8]| {
    if let Some(r) = AuditRecord::decode(data) {
        assert_eq!(AuditRecord::decode(&r.encode()).as_ref(), Some(&r), "a record that does not round-trip");
        let named = AuditRecord {
            event: r.event.clone().naming(Some(Party::source("203.0.113.9")), Some(Party::claimed("local", "mallory"))),
            ..r.clone()
        };
        let unnamed = AuditRecord {
            event: r.event.clone().naming(None, None),
            ..r.clone()
        };
        assert_eq!(AuditRecord::decode(&named.encode()).as_ref(), Some(&unnamed), "a party was written by its name");
        // A DDL record's grantee the log has not pseudonymised is written as
        // a target naming no grantee, byte for byte.
        if let AuditEvent::Ddl { target: Some(t), .. } = &r.event {
            let with = |grantee: Option<Party>| {
                let mut t = (**t).clone();
                t.grantee = grantee;
                AuditRecord {
                    event: match r.event.clone() {
                        AuditEvent::Ddl { command, statement, .. } => AuditEvent::Ddl {
                            command,
                            statement,
                            target: Some(Box::new(t)),
                        },
                        other => other,
                    },
                    ..r.clone()
                }
            };
            assert_eq!(
                with(Some(Party::subject("local", "alice"))).encode(),
                with(None).encode(),
                "a grantee was written by its name"
            );
        }
        let word = |at: usize| data.get(at..at + 8).map_or(0, |b| u64::from_be_bytes(b.try_into().expect("8")));
        let reporting = AuditRecord {
            dropped: Some(Dropped {
                events: word(0).max(1),
                since: word(8),
            }),
            ..r
        };
        assert_eq!(
            AuditRecord::decode(&reporting.encode()).as_ref(),
            Some(&reporting),
            "a record reporting a loss that does not round-trip"
        );
    }
    let _ = Subjects::decode(data);
    // The parties, written apart from the subjects: bytes restored only as
    // they were written, and refused otherwise with the table left as it was.
    let mut t = Subjects::new();
    if t.restore_parties(data).is_ok() {
        assert_eq!(t.encode_parties(), data, "parties that do not round-trip");
    } else {
        assert_eq!(t.parties_held(), 0, "refused parties were restored");
    }
    // A segment's frame, as a start reads each segment in turn.
    let mut t = Subjects::new();
    let replaced = t.load_frame(SEGMENT, data);
    let named = Subjects::replaced_by(data);
    if let Ok(replaced) = replaced {
        assert_eq!(named, Ok(replaced), "a frame read without loading it names other segments than loading it does");
        // A frame that loaded holds something, and written whole as a
        // segment of its own, in this one's place, it holds the same read
        // alone, and read after this one, which it lets go of first.
        let whole = t.merged_frame(&[SEGMENT], &[]).expect("a frame that loaded holds something");
        let mut alone = Subjects::new();
        assert_eq!(alone.load_frame(SEGMENT + 1, &whole), Ok(vec![SEGMENT]), "a segment written whole was refused");
        let before = Subjects::decode(&t.encode()).expect("the table written whole reads back");
        assert_eq!(
            t.load_frame(SEGMENT + 1, &whole),
            Ok(vec![SEGMENT]),
            "a segment written whole was refused after the one it takes the place of"
        );
        for (read, what) in [(&alone, "read alone"), (&t, "read after the one it takes the place of")] {
            assert!(
                read.holds_all_of(&before) && before.holds_all_of(read),
                "a segment written whole, {what}, does not hold what the frame held"
            );
        }
    }
    // A realm's parties, from its own file: bytes restored only as they were
    // written, and refused otherwise with the table left as it was.
    let mut t = Subjects::new();
    if t.restore_party_file(PARTY_REALM, data).is_ok() {
        let held = t.parties_held();
        if held > 0 {
            assert_eq!(t.encode_party_file(PARTY_REALM).as_deref(), Some(data), "a realm's parties that do not round-trip");
            assert!(t.restore_party_file(PARTY_REALM, data).is_err(), "a realm's parties were read from its file twice");
            assert_eq!(t.parties_held(), held, "a refused file changed the parties held");
        }
    } else {
        assert_eq!(t.parties_held(), 0, "a refused file's parties were restored");
    }
    // The record of the table's files: read only as it was written.
    if let Some(index) = TableIndex::decode(data) {
        assert_eq!(index.encode(), data, "a record of the table's files that does not round-trip");
    }
});
