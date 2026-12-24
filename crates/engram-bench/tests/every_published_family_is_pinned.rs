//! Every catalogue family a published or baselined number was measured
//! against is pinned here, the way `the_frozen_lsqb_digest_is_pinned.rs` pins
//! `statements.json`.
//!
//! Why a pin and not just a digest: nothing at runtime notices a family's bytes
//! moving. The checked-in BI baselines were recorded by a harness that read
//! `snb-bi.json` with CRLF line endings (`1e527223a70f57eb`, the same text as
//! `51f30a97cca92150`), and until that was declared the reporter refused every
//! candidate gated against them. Nobody saw it, because a refusal is only
//! printed when somebody runs the gate. A pin makes a move a test failure in
//! the change that causes it, where the reason is still known.
//!
//! When a pin here fails, the edit is one of two kinds:
//!
//! * **Prose only** (a note, a status description, a `verification` record):
//!   declare `(old, new)` in `catalogue::EQUIVALENT_DIGESTS` with its reason,
//!   add the pair to `DECLARED` below, and move the pin.
//! * **A statement changed**: the numbers taken against the old text are
//!   retired for that family's tables. Move the pin, and re-record any
//!   baseline that ran the changed statement. The regression gate compares
//!   baselines key by key (`report::gate_compare`), and
//!   `the_checked_in_baselines_still_gate.rs` says which baseline is affected.

use engram_bench::catalogue;

/// `(family, FNV-1a of its file, bytes)` as of 2026-09-28.
const PINS: [(&str, u64, usize); 4] = [
    ("snb-interactive", 0x866c_9480_d249_b11a, 138_074),
    ("snb-bi", 0xa422_fc84_6d0c_6f06, 143_398),
    ("finbench", 0xdac7_bf96_7942_8b18, 64_054),
    ("graphalytics", 0x9644_c97a_7faf_9be5, 4_354),
];

/// Every declared prose-only pair, `(family, before, after)`, each with its
/// reason in `catalogue::EQUIVALENT_DIGESTS`' documentation.
const DECLARED: [(&str, u64, u64); 5] = [
    ("lsqb-stress", 0x6d90_c151_3a6a_cd0e, 0x2cf6_26ba_1f17_8f53),
    // Ten notes that still said nothing in the file had run, marked superseded.
    ("snb-interactive", 0x4112_654a_0429_497d, 0x866c_9480_d249_b11a),
    // `every_entry_here_is_unverified` superseded; `rewrite` declared.
    ("snb-bi", 0x51f3_0a97_cca9_2150, 0xa422_fc84_6d0c_6f06),
    // Three notes that said no corpus or loader existed, marked superseded.
    ("finbench", 0xd57a_9654_ec5a_ab55, 0xdac7_bf96_7942_8b18),
    // The 0.2.0 comparison's harness: 51f30a97's text with CRLF line endings.
    ("snb-bi", 0x1e52_7223_a70f_57eb, 0xa422_fc84_6d0c_6f06),
];

#[test]
fn every_published_family_is_pinned() {
    for (name, pinned, bytes) in PINS {
        let family = catalogue::family(name).unwrap_or_else(|| panic!("no family `{name}`"));
        assert_eq!(
            (family.digest(), family.source.len()),
            (pinned, bytes),
            "\n\
             crates/engram-bench/catalogue/{name}.json HAS CHANGED: its digest is now \
             {:#018x} over {} bytes, pinned at {pinned:#018x} over {bytes}.\n\
             \n\
             If the edit touched only prose, declare the pair in \
             catalogue::EQUIVALENT_DIGESTS with its reason and add it to DECLARED here. \
             If it changed a statement, the old numbers are retired for this family's \
             tables: move the pin, and re-record every baseline that ran the changed \
             statement (the_checked_in_baselines_still_gate.rs names them).",
            family.digest(),
            family.source.len(),
        );
    }
}

#[test]
fn every_declared_pair_is_listed_and_lands_on_the_pinned_bytes() {
    let hex = |d: u64| format!("{d:016x}");
    assert_eq!(
        catalogue::EQUIVALENT_DIGESTS.len(),
        DECLARED.len(),
        "a new pair needs its family and reason here"
    );
    for (family, before, after) in DECLARED {
        assert!(
            catalogue::EQUIVALENT_DIGESTS.contains(&(before, after)),
            "{family}: ({before:#018x}, {after:#018x}) is not declared"
        );
        // `after` is the family's CURRENT bytes: a pair whose `after` the file
        // has since moved off matches nothing, and must not linger as though it
        // still vouched for something.
        let current = catalogue::family(family).expect("family").digest();
        assert_eq!(after, current, "{family}: the pair's `after` is not the file");
        assert!(catalogue::same_statements(&hex(before), &hex(after)));
        assert!(catalogue::same_statements(&hex(after), &hex(before)));
    }
}

#[test]
fn a_pair_vouches_only_for_its_own_two_digests() {
    let hex = |d: u64| format!("{d:016x}");
    for (family, before, after) in DECLARED {
        // Pairs are exact and do not chain: two pairs' digests are not
        // thereby the same statements as each other.
        for (other, b2, a2) in DECLARED {
            if other != family {
                assert!(!catalogue::same_statements(&hex(before), &hex(b2)));
                assert!(!catalogue::same_statements(&hex(after), &hex(a2)));
            }
        }
        assert!(!catalogue::same_statements(&hex(before), &hex(before ^ 1)));
    }
}
