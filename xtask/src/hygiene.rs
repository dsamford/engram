//! `cargo xtask hygiene` — the seals, compiled; the key generator, fenced; and
//! every file an engine crate writes, classified.
//!
//! # The seals, in both directions
//!
//! Each rule below is a claim about the compiler, and this repo has shipped
//! guards that could not fire. So each is a FIXTURE PAIR: violations that must
//! fail to build — for the rule's reason, visibly in the error — and a
//! legitimate use that must build. A pair whose violation fails for an
//! unrelated reason (a typo, a renamed crate) would otherwise certify a rule it
//! never tested, and a pair whose legitimate side stopped building would prove
//! nothing either way.
//!
//! 1. **`Structural` is sealed** — a property value cannot become a key
//!    component, which in an LSM IS order-preserving encryption.
//! 2. **`ColumnMode` is sealed** — no third column-encryption mode (§6.5).
//! 3. **`SealedBytes` cannot be forged** — `StoredValue::Sealed` takes only
//!    bytes `engram-crypto` sealed, so the protected-KIND check certifies a
//!    fact, not a claim (§2.1).
//! 4. **`KeyRng` is sealed, and the seeded generator is absent from a build
//!    that did not ask for it** — key material never comes from a stream
//!    anyone with the seed can replay (§2.11).
//! 5. **No secret can be formatted for display** — `Share`, `BootstrapToken`,
//!    `UnlockKey` and `Secret` have no `Display`, directly or through a
//!    `Deref`, so none reaches a log line by being printed (remediation gate
//!    G8; the posture review's H9 printed every keystore share to stderr).
//! 6. **The misroute hook is absent from a build that did not ask for it** —
//!    `Graph::misroute_for_test` points a graph's rows at another namespace's,
//!    the fault the key view exists to refuse (remediation plan NEW-2), and
//!    no serving build may hold it.
//! 7. **Only the key ring makes a sealer** — `Sealer::new`, `Sealer::shared`,
//!    `Sealer::starting_at` and `derive_dek` are absent from a build that did
//!    not ask for a test's,
//!    so the bytes pair 3 admits were sealed under a key the ring holds, on a
//!    stream it reserved, not under any key a caller brought (remediation
//!    plan L6).
//! 8. **The hooks that run a caller's step inside a change are absent from a
//!    build that did not ask for them** — `set_schema_declare_hook_for_test`,
//!    `set_column_rewrite_hook_for_test` and `set_merge_race_hook_for_test`
//!    land a change where production's ordering forbids one: inside a
//!    declaration between its look for an encrypted property and its write,
//!    before a column rewrite's next batch, between a MERGE's match and its
//!    create (the NEW-7 review); `set_commit_record_hook_for_test`,
//!    `set_refresh_hook_for_test` and `set_range_catch_up_hook_for_test` run
//!    one inside a commit before its change-log entries are recorded, around
//!    every refresh pass, and inside a range-index catch-up between taking
//!    its delta and reading it (ledger L-1521); and
//!    `set_catch_up_section_hook_for_test` one inside a term, trigram,
//!    vector, relationship-vector or sparse index's catch-up between its
//!    first look at a change log and its stamp (ledger L-1520).
//!
//! # Secrets leave their types only where the list says
//!
//! Each of those types has one deliberate exit — `expose`, `into_exposed`,
//! `expose_hex`, `expose_token` — named so a scan can find it. Every non-test
//! call is listed in [`SECRET_EXIT_CALLERS`] with its count and why; an
//! unlisted call fails, and so does a listed one that is gone. A `Secret`'s
//! exits are engram-crypto's own working parts inside that crate, so only
//! calls outside it are listed. A share, an unlock key and the bootstrap token
//! leave their types only to be written to a file, so their calls are listed
//! wherever they are, their own crates included: the file writers are the
//! only callers.
//!
//! # Statement text is parsed only where the list says
//!
//! A name holding a backtick — a parameter map stores one today — ends a
//! quoted identifier wherever engram writes it into text it then parses, and
//! the rest of the name runs as statement text. So every non-test call of a
//! statement parser in the serving crates is listed in [`STATEMENT_PARSES`]
//! with its count and where its text comes from: a client's own statement, a
//! constant, or names quoted by the embedded library's `quoted`, which doubles
//! a backtick, as the lexer reads one back (ledgers L-2388 and L-2387). An
//! unlisted parse fails, and so does a listed one that is gone.
//!
//! # The fences, at the source
//!
//! Pair 4 proves a crate that does not enable `deterministic-keys` cannot name
//! the seeded generator. Two scans prove who does: only `engram-sim` may enable
//! the feature outside a `[dev-dependencies]` table — the workspace root's
//! manifest read too, since a feature on a `[workspace.dependencies]` entry is
//! every inheriting member's — and only `engram-crypto` and `engram-sim` may
//! name the type outside a test. A third proves the type is still defined
//! behind the feature: the pair's violation fails with its name whether it is
//! gated, renamed or gone, so without it that failure certifies nothing. Pair 6
//! and the same three scans hold `misroute-for-test` and `misroute_for_test` to
//! `engram-graph` and `engram-sim`; the three scans hold `race-hooks-for-test`
//! — its hooks, the fault that refuses a point-in-time view taken again, the
//! seam that has a build report a measurement switch it was not compiled with,
//! and the test's items that change how the engine works or build what no
//! statement asked for, each an entry of the FENCES list, which a test holds to
//! every one the tree defines — the same way, with pair 8 for the seven hooks
//! that run a step inside a change, a commit's record, a refresh pass or a
//! catch-up, and a fourth scan refuses a test's item — a `pub fn` whose name
//! ends in `_for_test`, outside a test and a harness — that no fence holds
//! where it is defined, unless it is no hook and a review lists it as a report
//! that only reads; they hold engram-store's `fault-hooks-for-test` and what it
//! gates — the fault that presents a sealed value at a key too short to name a
//! realm, the seam that lowers a block cache's floor, the seam that admits a
//! block a cache counts at the size it is told, the seam that gives a
//! store persisted indexes no file vouched for, the seam that reads a volume's
//! free space in place of the volume, and the seam that holds a store's log
//! latch from outside it — to `engram-store` and `engram-sim`; and pair 7 and
//! the scans hold `sealers-for-test` and the sealers it gates to
//! `engram-crypto` and `engram-sim`; they hold engram-bolt's
//! `stall-seam-for-test` and the seam the availability gate's canaries stall
//! one realm in to `engram-bolt` and `engram-sim`, and its
//! `databases-for-test` to `engram-bolt` and tests alone. The scans hold
//! `measurement-switches` and the bookmark switch it gates to `engram-bolt`,
//! `engram-sim` and `engram-bench`, which measures and never serves, and admit
//! `engram-bench` to no other fence. "Outside a test" is outside a crate's
//! `tests`, `benches` and `examples` and outside a `#[cfg(test)]` item of its
//! `src`: a unit-test module is never in a serving build, and engram-server's
//! arm the column-rewrite and schema-declare hooks from `src/admin.rs`. And a
//! workflow builds a serving crate — the server, the library, the C library —
//! in a cargo invocation of its own: one invocation builds each crate once,
//! with every feature any crate it builds enables, so a server built beside a
//! harness holds the harness's fenced features. The workspace is virtual and
//! has no default members, so a build that names no package, asks for the whole
//! workspace or names one by a glob selects every member it matches, the
//! harnesses among them: it is refused unless it excludes them, or is reviewed
//! onto [`EVERY_MEMBER_BUILDS_REVIEWED`] with why nothing it builds is served.
//!
//! # Measurement switches, on the command line only
//!
//! A cost measured against none needs a build without the mechanism, or a
//! lever that takes it away: the cancellation checkpoints compiled out, the
//! commit word cut to one increment, the plaintext refusal skipped
//! (remediation plan V12). Each is a cargo feature in [`SWITCHES`], and a
//! serving build with one on breaks a promise. So a switch is named only by
//! its own key in the `[features]` tables of the crates listed for it — the
//! crate that declares it and those that forward it, under the same name, to
//! a measurement build asking on the command line. No other feature may name
//! it, so no alias carries it into a default or a dependency table. It is
//! never named as a default, in a dependency table, in the workspace root, in
//! the repository's cargo configuration, a build script or a workflow (which
//! may not ask for `--all-features` either), and in `[dev-dependencies]` only
//! by its own crate, for a lever that changes nothing until a test pulls it.
//! A build that asks for one on its command line is not refused: that is how
//! a measurement asks. Every listed crate must
//! declare it and every listed source gate code on it — an attribute that
//! compiles code in or out, or a `cfg!` that branches, never a const that
//! only reports the switch — or the rule holds a name that switches nothing.
//! A command line is not the gate's to hold, so a switch that changes a build
//! by being on is named in engram-graph's `measurement_build` too, the list
//! by which a server's boot and a library database's open refuse to serve a
//! build unless told it serves a measurement; one that list does not name is
//! refused. The boot, the server binary and the library's open each ask that
//! refusal, and act on its answer, before they open their store or lock their
//! data directory ([`MEASUREMENT_BUILD_REFUSED_IN`]). The rule proves itself
//! on fixture trees.
//!
//! # The file-writer register
//!
//! A range-index sidecar that nobody thought about put one tenant's sorted
//! values where another tenant's index was looked up (§2.7). The durable fix is
//! that the next such file fails a gate rather than a review: every call that
//! creates or writes a file in an engine crate's non-test code must be listed,
//! with its class, in `xtask/file-writers.txt`. An unlisted writer fails; so
//! does a listed one that no longer exists, so the register stays true.
//!
//! `shape-only` — "this file holds no value" — is allowed only for a writer
//! reviewed onto [`SHAPE_ONLY_REVIEWED`], because the files retrieval adds
//! (an HNSW graph, a posting list, a term index) look like structure and
//! carry plaintext or its geometry (remediation plan NEW-6). The rule proves
//! itself on a fixture first.
//!
//! A rename or a link is a writer too, and a promise: the file is under its
//! name. A power loss can take that back until the directory holding the name
//! is synced, so every rename and link in the scanned code is followed, in its
//! own function, by `engram_log::sync_parent_dir` (remediation plan M18), and
//! the register's `durable rename` column says which writers publish so. A
//! rename left unsynced loses a key row, rewinds a nonce-stream fence or drops
//! an audit record after its caller was told it was done. This rule proves
//! itself on a fixture as well.
//!
//! An `unsealed-tenant-data` writer — tenant data in the clear, outside the
//! store's sealing — names, in backquotes in its register entry, the refusal
//! that keeps it from writing a sealed store's values in the clear without
//! the release they need (`refuse_sealed`, for one), and calls it before it
//! writes (the security plan's NEW-11). An entry that names none, a refusal
//! the file does not define, or a writer that calls it late or never, is
//! refused. Its entry names the step that seals it too, in the words "the
//! step that seals it is …", so the register says how each plaintext writer
//! ends; an entry that does not is refused. Both rules prove themselves on
//! fixtures as well.
//!
//! # The change feed ships envelopes
//!
//! The store's log feed — `log_tail`, `log_range_of`,
//! `log_range_of_unreleased`, `log_entry_parts` — hands out entries as the
//! log holds them: a plaintext `(realm, ns)`
//! routing header, and each value as its tenant's envelope, whose header
//! names its key generation — a key id with the routing header — and it
//! opens nothing on the way (NEW-11). A consumer that reads a value from the
//! feed opens it through the running statement's key view
//! (`Store::log_entry_opened`); one that takes `log_entry_parts`' value as
//! it comes is refused, wherever it is. The rule proves itself on a fixture
//! first.
//!
//! # A statement reaches a log line only by its shape
//!
//! No print macro in the wire, the server, the engine or the parser formats a
//! statement except `engram_bolt::log_statement`, which writes it with every
//! literal a placeholder and every control character escaped (remediation
//! gate G9).
//!
//! # A client's text reaches a line only escaped
//!
//! No print or format macro in any crate's code formats an
//! `engram_observe::ClientText` other than through its `escaped()`, or its
//! raw text other than as `escape_for_log`'s argument (gate G9 again). The
//! type has no `Display`, so the compiler refuses the rest. The rule proves
//! itself on a fixture first.
//!
//! # Tests reach a server over TLS
//!
//! Every test that talks to a server connects through the shared TLS
//! harness, `crates/engram-test-tls`, to a server configured as production's
//! is; the tests of the plaintext policy itself are listed, by function and
//! with why, in `xtask/plaintext-tests.txt`. See `plaintext_tests.rs`. The
//! rule proves itself on a fixture first.
//!
//! # Text is not UTF-8 read as Windows-1252
//!
//! No source, manifest, script, test scenario or text file under `crates/`,
//! `xtask/`, `fuzz/` and the book's sources (the kinds
//! `DECODED_TEXT_EXTENSIONS` names), and none of the root's Markdown, holds
//! UTF-8 that a script read in the system's code page and wrote back, which
//! shows each character of two or three bytes as two or three (ledger
//! L-1545). The rule proves itself on a fixture first.
//!
//! # Text holds no control byte
//!
//! No source or manifest under `crates/`, `xtask/` and `fuzz/`, and no page
//! of the book's sources, holds a C0 control byte but the tab and the line
//! feed (ledger L-2149): a literal NUL in a test's byte string made grep and
//! diff take the file for binary. Such a byte is written as its escape. The
//! rule proves itself on a fixture first.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::GateResult;

struct Pair {
    rule: &'static str,
    /// Each must FAIL to build.
    violations: &'static [&'static str],
    /// At least one must appear in each violation's errors, or the build
    /// failed for some other reason and the pair proves nothing.
    because: &'static [&'static str],
    /// Must build.
    legitimate: &'static str,
}

const PAIRS: &[Pair] = &[
    Pair {
        rule: "a property value cannot become a key component (Structural is sealed)",
        violations: &["use engram_key::Structural;
/// Stands in for a user-supplied property value.
pub struct PropertyValue(pub String);
impl Structural for PropertyValue {
    fn encode_into(&self, out: &mut Vec<u8>) { out.extend_from_slice(self.0.as_bytes()); }
}
fn main() {}
"],
        because: &["Sealed", "private", "E0277"],
        legitimate: "use engram_key::{Realm, Structural};
fn main() {
    let mut out = Vec::new();
    Realm(1).encode_into(&mut out);
    assert_eq!(out, vec![0, 0, 0, 1]);
}
",
    },
    Pair {
        rule: "no column-encryption mode exists outside engram-crypto (ColumnMode is sealed)",
        violations: &["use engram_crypto::column::{ColumnMode, Mode};
/// A third mode — an order-revealing one, say.
pub struct Ordered;
impl ColumnMode for Ordered { const MODE: Mode = Mode::Searchable; }
fn main() {}
"],
        because: &["Sealed"],
        legitimate: "use engram_crypto::column::{ColumnMode, Mode, Randomized, Searchable, Shape};
fn main() {
    assert_eq!(Randomized::MODE, Mode::Randomized);
    assert!(Searchable::MODE.permits(Shape::Equality).is_ok());
    assert!(Mode::Searchable.permits(Shape::Range).is_err());
}
",
    },
    Pair {
        rule: "raw bytes cannot be passed off as sealed (SealedBytes has no public mint)",
        violations: &[
            "fn main() {
    let _ = engram_store::StoredValue::Sealed(b\"hunter2\".to_vec());
}
",
            "fn main() {
    let _ = engram_store::StoredValue::Sealed(engram_crypto::SealedBytes::from(b\"hunter2\".to_vec()));
}
",
            "fn main() {
    let _ = engram_store::StoredValue::Sealed(engram_crypto::SealedBytes(b\"hunter2\".to_vec()));
}
",
            "fn main() {
    let _ = engram_store::StoredValue::Sealed(engram_crypto::SealedBytes::mint(b\"hunter2\".to_vec()));
}
",
        ],
        because: &["SealedBytes", "private"],
        legitimate: SEALED_BY_THE_RING,
    },
    Pair {
        rule: "key material comes only from the operating system's generator in a build that did not ask for the seeded one (KeyRng is sealed; DeterministicKeyRng is feature-gated)",
        violations: &[
            "/// A generator anyone can predict.
pub struct Zero;
impl engram_crypto::KeyRng for Zero {
    fn fill(&self, d: &mut [u8]) -> Result<(), engram_crypto::RngUnavailable> { d.fill(0); Ok(()) }
}
fn main() {}
",
            "use engram_crypto::DeterministicKeyRng;
fn main() { let _ = DeterministicKeyRng::from_seed(1); }
",
        ],
        because: &["Sealed", "DeterministicKeyRng"],
        legitimate: "use engram_crypto::{Dek, KeyEpoch, KeyId, SystemKeyRng};
use engram_key::Realm;
fn main() {
    let id = KeyId::new(Realm(1), KeyEpoch(1));
    let _ = Dek::generate(id, &SystemKeyRng::new());
}
",
    },
    Pair {
        rule: "no secret can be formatted into a log line (Share, BootstrapToken, UnlockKey and Secret have no Display, directly or through a Deref)",
        violations: &[
            "fn leak(s: &engram_keystore::Share) -> String { format!(\"{s}\") }
fn main() {}
",
            "fn leak(s: &engram_keystore::Share) -> String { s.to_string() }
fn main() {}
",
            "fn leak(t: &engram_authz::BootstrapToken) -> String { format!(\"{t}\") }
fn main() {}
",
            "fn leak(t: &engram_authz::BootstrapToken) -> String { t.to_string() }
fn main() {}
",
            "fn leak(k: &engram_keystore::UnlockKey) -> String { format!(\"{k}\") }
fn main() {}
",
            "fn leak(k: &engram_keystore::UnlockKey) -> String { k.to_string() }
fn main() {}
",
            "fn leak(s: &engram_crypto::Secret) -> String { format!(\"{s}\") }
fn main() {}
",
            "fn leak(s: &engram_crypto::Secret) -> String { s.to_string() }
fn main() {}
",
        ],
        because: &["std::fmt::Display"],
        legitimate: "use engram_crypto::{Secret, SystemKeyRng};
use engram_keystore::{Share, UnlockKey};
/// A share is read only through its named exit.
fn deliver(s: &Share) -> usize { s.expose_hex().len() }
fn main() {
    let _ = deliver;
    let s = Secret::new(b\"hunter2\".to_vec());
    assert!(!format!(\"{s:?}\").contains(\"hunter2\"));
    let k = UnlockKey::new([0xab; 32]);
    assert!(!format!(\"{k:?}\").contains(\"abab\"));
    let (_auth, t) = engram_authz::BootstrapAuthenticator::arm(&SystemKeyRng::new(), 0, 60_000)
        .expect(\"arm\");
    assert!(!format!(\"{t:?}\").contains(t.expose_token()));
}
",
    },
    Pair {
        rule: "a graph's rows can be pointed at another namespace's only in a build that asked for it (misroute_for_test is feature-gated)",
        violations: &["use engram_key::{Namespace, Realm};
fn main() {
    let mut g = engram_graph::Graph::new(engram_store::Store::new(), Realm(1), Namespace(1));
    g.misroute_for_test(Realm(2), Namespace(2));
}
"],
        because: &["misroute_for_test"],
        legitimate: "use engram_key::{Namespace, Realm};
fn main() {
    let g = engram_graph::Graph::new(engram_store::Store::new(), Realm(1), Namespace(1));
    assert_eq!(g.coordinate(), (Realm(1), Namespace(1)));
}
",
    },
    // Remediation plan L6: a sealer over a key the caller brought — random,
    // or derived from a constant — would mint sealed bytes the key ring never
    // vouched for, and pair 3's admission token would certify "sealed under
    // some key".
    Pair {
        rule: "only the key ring makes a sealer in a build that did not ask for a test's (Sealer::new, Sealer::shared, Sealer::starting_at and derive_dek are feature-gated)",
        violations: &[
            "use engram_crypto::{Dek, KeyEpoch, KeyId, Sealer, Secret, StreamId, SystemKeyRng};
use engram_key::Realm;
fn main() {
    let dek = Dek::generate(KeyId::new(Realm(1), KeyEpoch(1)), &SystemKeyRng::new()).expect(\"a key\");
    let _ = Sealer::new(dek, StreamId(0)).seal(&Secret::new(b\"x\".to_vec()));
}
",
            "use engram_crypto::{Dek, KeyEpoch, KeyId, Sealer, Secret, StreamId, SystemKeyRng};
use engram_key::Realm;
fn main() {
    let dek = Dek::generate(KeyId::new(Realm(1), KeyEpoch(1)), &SystemKeyRng::new()).expect(\"a key\");
    let _ = Sealer::shared(std::sync::Arc::new(dek), StreamId(0)).seal(&Secret::new(b\"x\".to_vec()));
}
",
            "use engram_crypto::{Dek, KeyEpoch, KeyId, Sealer, Secret, StreamId, SystemKeyRng};
use engram_key::Realm;
fn main() {
    let dek = Dek::generate(KeyId::new(Realm(1), KeyEpoch(1)), &SystemKeyRng::new()).expect(\"a key\");
    let _ = Sealer::starting_at(dek, StreamId(0), 0).seal(&Secret::new(b\"x\".to_vec()));
}
",
            "fn main() {
    let _ = engram_crypto::derive_dek(&[1; 32], engram_key::Realm(1));
}
",
        ],
        because: &["sealers-for-test", "found for struct `Sealer`", "derive_dek"],
        legitimate: SEALED_BY_THE_RING,
    },
    // The NEW-7 review: a hook that runs a caller's step inside a change is
    // a way to land a change where production's ordering forbids one — an
    // index declared over a property an ENCRYPT has just taken, a write
    // between a rewrite's batches, a create between a MERGE's match and its
    // own create — so no serving build may hold one. Ledger L-1521 adds the
    // three the engine's own tests arm: a step inside a commit before its
    // change-log entries are recorded, with its write fence held; one around
    // every refresh pass; one inside a range-index catch-up, between taking
    // its delta and reading it. Ledger L-1520 adds one inside a term,
    // trigram, vector or sparse index's catch-up, between its first look at
    // a change log and its stamp.
    Pair {
        rule: "a caller's step runs inside a declaration, a column rewrite, a MERGE, a commit's record, a refresh pass or a derived index's catch-up only in a build that asked for it (set_schema_declare_hook_for_test, set_column_rewrite_hook_for_test, set_merge_race_hook_for_test, set_commit_record_hook_for_test, set_refresh_hook_for_test, set_range_catch_up_hook_for_test and set_catch_up_section_hook_for_test are feature-gated)",
        violations: &[
            "use engram_key::{Namespace, Realm};
fn main() {
    let g = engram_graph::Graph::new(engram_store::Store::new(), Realm(1), Namespace(1));
    g.set_schema_declare_hook_for_test(None);
}
",
            "use engram_key::{Namespace, Realm};
fn main() {
    let g = engram_graph::Graph::new(engram_store::Store::new(), Realm(1), Namespace(1));
    g.set_column_rewrite_hook_for_test(None);
}
",
            "use engram_key::{Namespace, Realm};
fn main() {
    let g = engram_graph::Graph::new(engram_store::Store::new(), Realm(1), Namespace(1));
    g.set_merge_race_hook_for_test(None);
}
",
            "use engram_key::{Namespace, Realm};
fn main() {
    let g = engram_graph::Graph::new(engram_store::Store::new(), Realm(1), Namespace(1));
    g.set_commit_record_hook_for_test(None);
}
",
            "use engram_key::{Namespace, Realm};
fn main() {
    let g = engram_graph::Graph::new(engram_store::Store::new(), Realm(1), Namespace(1));
    g.set_refresh_hook_for_test(None);
}
",
            "use engram_key::{Namespace, Realm};
fn main() {
    let g = engram_graph::Graph::new(engram_store::Store::new(), Realm(1), Namespace(1));
    g.set_range_catch_up_hook_for_test(None);
}
",
            "use engram_key::{Namespace, Realm};
fn main() {
    let g = engram_graph::Graph::new(engram_store::Store::new(), Realm(1), Namespace(1));
    g.set_catch_up_section_hook_for_test(None);
}
",
        ],
        because: &[
            "set_schema_declare_hook_for_test",
            "set_column_rewrite_hook_for_test",
            "set_merge_race_hook_for_test",
            "set_commit_record_hook_for_test",
            "set_refresh_hook_for_test",
            "set_range_catch_up_hook_for_test",
            "set_catch_up_section_hook_for_test",
        ],
        legitimate: "use engram_key::{Namespace, Realm};
fn main() {
    let g = engram_graph::Graph::new(engram_store::Store::new(), Realm(1), Namespace(1));
    assert_eq!(g.with_schema_fenced(|| 7), 7);
}
",
    },
];

/// A value sealed the one way a serving build can seal one — by the key
/// ring, under a key it holds, on a stream it reserved — and admitted by the
/// store as sealed: the legitimate side of pairs 3 and 7.
const SEALED_BY_THE_RING: &str = "use std::sync::Arc;
use engram_crypto::{KeyRing, KeyRingConfig, KeyRng, KeyTable, LocalCustodian, MemoryKeyTable, Secret, SystemKeyRng};
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::{Store, StoredValue};
fn main() {
    let rng: Arc<dyn KeyRng> = Arc::new(SystemKeyRng::new());
    let ring = KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [1; 32])], Arc::clone(&rng))),
        Arc::new(MemoryKeyTable::new()) as Arc<dyn KeyTable>,
        rng,
        KeyRingConfig::default(),
    );
    ring.provision(Realm(1), 0).expect(\"a key\");
    let mut sealer = ring.sealer(Realm(1)).expect(\"the ring's sealer\");
    let env = sealer.seal(&Secret::new(b\"x\".to_vec()));
    let store = Store::new();
    let prefix = KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::PROTECTED_PROPERTY,
        partition: Partition(1),
    };
    store.put(&prefix, b\"k\", StoredValue::Sealed(env)).expect(\"a sealed put lands\");
}
";

pub(crate) fn gate(root: &Path) -> GateResult {
    let mut findings = Vec::new();
    let pairs = run_pairs(root, &crate::gate_cargo(), &|k| std::env::var_os(k), &mut findings);
    let fence = fences(root, &mut findings);
    let switches = measurement_switches(root, &mut findings);
    let register = file_writer_register(root, &mut findings);
    let registry = one_registry(root, &mut findings);
    let audit = audit_cannot_reach_a_value(root, &mut findings);
    let materialise = one_materialisation_site(root, &mut findings);
    let choke = every_store_write_is_a_primitive_or_reviewed(root, &mut findings);
    let client_input = client_values_carry_no_identity(root, &mut findings);
    let secret_exits = secret_exits_are_listed(root, &mut findings);
    let statement_parses = statement_parses_are_listed(root, &mut findings);
    let statement_logs = statements_reach_logs_only_by_their_shape(root, &mut findings);
    let client_text = client_text_reaches_lines_only_escaped(root, &mut findings);
    let every_realm = system_views_only_where_reviewed(root, &mut findings);
    let feed = change_feed_ships_envelopes(root, &mut findings);
    let tls_tests = crate::plaintext_tests::tests_over_tls(root, &mut findings);
    let continuations = strings_keep_their_line_continuations(root, &mut findings);
    let decoded = text_is_not_mis_decoded(root, &mut findings);
    let control = text_holds_no_control_bytes(root, &mut findings);
    let temp_paths = temp_paths_are_their_processs_own(root, &mut findings);
    let held_checks = row_budget_checks_pass_their_bytes(root, &mut findings);
    let charged = built_ins_are_reached_only_charged(root, &mut findings);
    let wrapped = wrappings_do_not_grow(root, &mut findings);
    let foreign = crate::foreign_names::stay_out(root, &mut findings);
    let serial = crate::serial_tests::registered(root, &mut findings);
    let databases = crate::databases_whole::served_whole(root, &mut findings);
    let tall = crate::tall_trees::joined_shallow(root, &mut findings);
    GateResult {
        name: "hygiene",
        passed: findings.is_empty(),
        scanned: format!(
            "{pairs}; {fence}; {switches}; {register}; {registry}; {audit}; {materialise}; {choke}; {client_input}; \
             {secret_exits}; {statement_parses}; {statement_logs}; {client_text}; {every_realm}; {feed}; {tls_tests}; {continuations}; \
             {decoded}; {control}; {temp_paths}; {held_checks}; {charged}; {wrapped}; {foreign}; {serial}; {databases}; {tall}"
        ),
        findings,
    }
}

// ─── The reviewed system views, each only where it was reviewed ─────────────

/// Where the store defines its key views.
const KEY_VIEW_RS: &str = "crates/engram-store/src/key_view.rs";

/// A key view that reaches past one statement's coordinate or one graph's:
/// its constructor's name, `MaintenanceView::{name}`, the line that defines
/// it in [`KEY_VIEW_RS`], what it reaches, and the functions reviewed to call
/// it, `(file, function, why)`.
struct SystemView {
    name: &'static str,
    defined: &'static str,
    reaches: &'static str,
    sites: &'static [(&'static str, &'static str, &'static str)],
}

/// The reviewed system views (remediation plan NEW-1 and its follow-up).
/// Every other key view names a statement's coordinate and the namespaces it
/// was handed, or one graph's: [`KEY_VIEW_RS`]'s `MaintenanceView::graph`.
const SYSTEM_VIEWS: &[SystemView] = &[
    SystemView {
        name: "all_realms",
        // Crate-private: nothing outside the store constructs it at all.
        defined: "pub(crate) fn all_realms(",
        reaches: "every realm's rows, any tenant's",
        sites: &[(
            ALL_REALMS_BUILT_BY.0,
            ALL_REALMS_BUILT_BY.1,
            "the start of a pass over every realm, which resolves the pass's remote keys before it hands the view out",
        )],
    },
    SystemView {
        name: "catalogue",
        defined: "pub fn catalogue(",
        reaches: "the security catalogue's rows",
        sites: &[(
            "crates/engram-server/src/admin.rs",
            "catalogue_view",
            "the catalogue read and written outside a statement: an administrative statement's commit, the key \
             a row is stored under, a boot's settle",
        )],
    },
    SystemView {
        name: "administration",
        defined: "pub fn administration(",
        reaches: "one graph's rows and the security catalogue's together",
        sites: &[(
            "crates/engram-server/src/admin.rs",
            "administering",
            "a column statement's work on its graph once its session's right to it was checked, an approval of \
             one, and a column job a start resumes, which record their progress in the catalogue in the graph's \
             own transaction",
        )],
    },
    // Reaches less than any other, and is held here for what it does not
    // do: it holds no remote unwraps, so work under it that is not nested in
    // a view of its own would wait on a custodian. And its sites are where
    // every administrative statement runs, with a catalogue of who may and,
    // for the databases alone, without one, so a site losing it — an
    // executor run with no view, whose read after the boot is refused by a
    // panic that ends the session — is found as a stale entry.
    SystemView {
        name: "administrative_statement",
        defined: "pub fn administrative_statement(",
        reaches: "no row, and holds no remote unwraps",
        sites: &[(
            "crates/engram-bolt/src/server.rs",
            "run_admin",
            "an administrative statement's executor, which reaches the catalogue and a graph's administration \
             through views of their own nested in it, so that an access outside them is refused by name",
        ), (
            "crates/engram-bolt/src/server/databases.rs",
            "run_open_databases",
            "a statement on databases where nobody logs on, whose executor writes the list under the catalogue's own \
             view, nested in it, and reads no row: it asks the key table, and whether a number holds rows without \
             opening one. An access outside that view fails the statement, as in run_admin",
        )],
    },
];

/// The one function that calls it (remediation plan M26): the start of a pass
/// over every realm, which resolves the remote keys of the realms the pass
/// may meet before it hands the view out — so no pass runs under every
/// realm's view without that resolve, and refuses each remote key it meets as
/// pending.
const ALL_REALMS_BUILT_BY: (&str, &str) = ("crates/engram-store/src/key_view.rs", "every_realm_pass");

/// How a pass over every realm begins, `key_view::every_realm_pass`: the
/// call [`ALL_REALMS_SITES`] holds to its functions, found as a path ending
/// in this name, as a system view's constructor is.
const EVERY_REALM_PASS: &str = "every_realm_pass";

/// The functions that run under every realm's key view (remediation plan
/// NEW-1), each begun through [`EVERY_REALM_PASS`] (M26): `(file, function,
/// why)`. Compaction rewrites, and WAL replay replays, whatever the files
/// hold; opening a directory adopts every graph's files. No statement runs in
/// any of them — a statement's view is its own coordinate and the namespaces
/// it was handed, and a graph's background work runs under that graph's
/// view.
const ALL_REALMS_SITES: &[(&str, &str, &str)] = &[
    ("crates/engram-store/src/lib.rs", "recover_entries", "WAL replay"),
    (
        "crates/engram-store/src/lib.rs",
        "open_paged_dir_with_wal_opts",
        "the replay of a paged directory's log as the store opens",
    ),
    ("crates/engram-store/src/lib.rs", "apply_replicated_admitting", "the replay of one replicated entry"),
    ("crates/engram-store/src/replica.rs", "apply", "the replay of a replica's batch, each entry's inside it"),
    (
        "crates/engram-store/src/lib.rs",
        "open_paged_dir_unsettled",
        "opening a directory: every graph's segments and index sidecars",
    ),
    ("crates/engram-store/src/lib.rs", "into_paged", "compaction: every resident segment rewritten to disk"),
    ("crates/engram-store/src/lib.rs", "spill_sealed_into_report", "compaction: the spill of sealed segments"),
    (
        "crates/engram-store/src/compact_paged.rs",
        "compact_paged_merging",
        "compaction of the paged segments, and an opt-in rewriting those written without keys",
    ),
    (
        "crates/engram-store/src/paged.rs",
        "sealed_values_open",
        "a backup's verification and restore: one value under each key of each graph a segment holds is opened, to \
         find a key that is missing, and nothing of it is handed on",
    ),
    (
        "crates/engram-store/src/lib.rs",
        "log_values_open",
        "the same of a backup's log",
    ),
];

/// Each view in [`SYSTEM_VIEWS`] is used only in the functions reviewed for
/// it, and defined once, at its line of [`KEY_VIEW_RS`] (remediation plan
/// NEW-1 and its follow-up). A view that reaches past one statement's or one
/// graph's coordinate is what a routing fault would need to read another
/// tenant's rows, so a new use of one is refused until it is reviewed onto its
/// list — and a listed function that no longer uses it is stale, and refused
/// too. Two of the constructors are public, so this rule is all that holds
/// them: a use is any path ending in the constructor's name — called or not,
/// however the type is spelled (`Self::`, `<MaintenanceView>::`, an alias),
/// split across lines or not — in a file of the store or one that names it,
/// and a rename of the type, which would hide a use from a reviewer, is
/// refused wherever it is. Test code may construct what it likes: a
/// `#[cfg(test)]` item and a crate's `tests` directory are not read.
///
/// Every realm's view is made only at [`ALL_REALMS_BUILT_BY`], the start of a
/// pass over every realm, which resolves the pass's remote keys first (M26),
/// and that pass is begun only from [`ALL_REALMS_SITES`], held the same way.
/// The rule proves itself on a fixture first, for every view and for the
/// pass: each form of an unlisted use is found, a listed one is not, and
/// neither is a module of that name.
fn system_views_only_where_reviewed(root: &Path, findings: &mut Vec<String>) -> String {
    for v in SYSTEM_VIEWS {
        let name = v.name;
        let fixture = format!(
            "use engram_store::MaintenanceView as Mv;\n\
             use engram_bench::{name}::Family;\n\
             type Renamed = engram_store::MaintenanceView;\n\
             pub fn reviewed_site() {{\n    let _v = key_view::install(MaintenanceView::{name}(ns));\n}}\n\
             // MaintenanceView::{name}(ns) in a comment is no call\n\
             fn run_a_statement() {{\n    with_key_view(MaintenanceView::{name}(ns), || {{}});\n}}\n\
             fn through_an_alias() {{\n    let _ = Mv::{name}(ns);\n}}\n\
             fn through_a_qualified_path() {{\n    let _ = <MaintenanceView>::{name}(ns);\n}}\n\
             impl MaintenanceView {{\n    fn through_self() -> Arc<KeyView> {{\n        Self::{name}(ns)\n    }}\n}}\n\
             fn as_a_function_item() {{\n    let _ = [ns].map(MaintenanceView::{name});\n}}\n\
             fn split_across_lines() {{\n    let _ = MaintenanceView::\n        {name}(ns);\n}}\n\
             fn a_module_of_that_name() {{\n    let _ = crate::{name}::FAMILIES;\n}}\n\
             #[cfg(test)]\nmod tests {{\n    fn t() {{ let _ = MaintenanceView::{name}(ns); }}\n}}\n"
        );
        let fixture_view = SystemView {
            sites: &[("fixture.rs", "reviewed_site", "the fixture's reviewed site")],
            ..*v
        };
        let (unlisted, listed) = system_view_calls(&fixture_view, "fixture.rs", &fixture);
        let expected: Vec<(String, usize)> = [
            ("run_a_statement", 9),
            ("through_an_alias", 12),
            ("through_a_qualified_path", 15),
            ("through_self", 19),
            ("as_a_function_item", 23),
            ("split_across_lines", 27),
        ]
        .into_iter()
        .map(|(f, n)| (f.to_string(), n))
        .collect();
        if unlisted != expected || listed != ["reviewed_site".to_string()] {
            findings.push(format!(
                "the system-view rule found {unlisted:?} unlisted and {listed:?} listed uses of \
                 `MaintenanceView::{name}` in its fixture, where it should find {expected:?} unlisted and \
                 `reviewed_site` listed: it would certify nothing"
            ));
        }
        let renamed = view_renames(&fixture);
        if renamed != [1, 3] {
            findings.push(format!(
                "the system-view rule found renames of `MaintenanceView` on lines {renamed:?} of its fixture, \
                 where they are on lines 1 and 3: it would certify nothing"
            ));
        }
    }
    const PASS_FIXTURE: &str = concat!(
        "pub fn recover_with() {\n",
        "    let _all = key_view::every_realm_pass(at_rest, |_| true);\n",
        "}\n",
        "// key_view::every_realm_pass(at_rest, |_| true) in a comment is no call\n",
        "fn run_a_statement() {\n",
        "    with_key_view(crate::key_view::every_realm_pass(None, |_| true), || {});\n",
        "}\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    fn t() { let _ = key_view::every_realm_pass(None, |_| true); }\n",
        "}\n",
    );
    let found = view_sites(PASS_FIXTURE, EVERY_REALM_PASS);
    if found != [("recover_with".to_string(), 2), ("run_a_statement".to_string(), 6)] {
        findings.push(format!(
            "the every-realm rule found {found:?} in its fixture, where passes begin on lines 2 and 6: it would \
             certify nothing"
        ));
    }
    let mut files = Vec::new();
    crate::rust_files(&root.join("crates"), &mut files);
    let mut seen: Vec<(&str, String, String)> = Vec::new();
    let mut defined: Vec<usize> = vec![0; SYSTEM_VIEWS.len()];
    let mut built = 0usize;
    let mut passes: Vec<(String, String)> = Vec::new();
    for f in &files {
        let rel = rel(root, f);
        // A crate's integration tests are test code.
        if rel.split('/').nth(2) == Some("tests") {
            continue;
        }
        let Ok(text) = fs::read_to_string(f) else {
            continue;
        };
        for n in view_renames(&text) {
            findings.push(format!(
                "{rel}:{n}: `MaintenanceView` renamed: a use of a system view's constructor under another name \
                 is one its review would not see. Name the type `MaintenanceView`."
            ));
        }
        // The pass is the store's own, crate-private: only its files begin one.
        if rel.starts_with("crates/engram-store/src/") {
            for (func, n) in view_sites(&text, EVERY_REALM_PASS) {
                if ALL_REALMS_SITES.iter().any(|(file, name, _)| *file == rel && *name == func) {
                    passes.push((rel.clone(), func));
                } else {
                    findings.push(format!(
                        "{rel}:{n}: `key_view::{EVERY_REALM_PASS}` in `{func}`, which is not compaction, replay or a \
                         directory open: a key view of every realm reads any tenant's rows. Run it under its \
                         statement's view or its graph's `MaintenanceView::graph`, or review it onto ALL_REALMS_SITES."
                    ));
                }
            }
        }
        // Only the store and a file that names it can reach the type; a
        // function of the same name anywhere else is another function.
        if !(rel.starts_with("crates/engram-store/src/") || text.contains("MaintenanceView") || text.contains("engram_store")) {
            continue;
        }
        for (i, v) in SYSTEM_VIEWS.iter().enumerate() {
            if rel == KEY_VIEW_RS {
                defined[i] += text.lines().filter(|l| l.trim_start().starts_with(v.defined)).count();
            }
            if (rel.as_str(), v.name) == (ALL_REALMS_BUILT_BY.0, "all_realms") {
                built += view_sites(&text, v.name)
                    .iter()
                    .filter(|(func, _)| func == ALL_REALMS_BUILT_BY.1)
                    .count();
            }
            let (unlisted, listed) = system_view_calls(v, &rel, &text);
            for (func, n) in unlisted {
                findings.push(format!(
                    "{rel}:{n}: `MaintenanceView::{}` in `{func}`, which is not reviewed for it: that key view \
                     reaches {}. Run the work under its statement's view or its graph's `MaintenanceView::graph`, \
                     or review it onto the view's sites in SYSTEM_VIEWS.",
                    v.name, v.reaches
                ));
            }
            seen.extend(listed.into_iter().map(|func| (v.name, rel.clone(), func)));
        }
    }
    for v in SYSTEM_VIEWS {
        for (file, name, _) in v.sites {
            if !seen.iter().any(|(c, f, n)| *c == v.name && f == file && n == name) {
                findings.push(format!(
                    "SYSTEM_VIEWS lists `{name}` in {file} for `MaintenanceView::{}`, which it no longer uses: \
                     remove the stale entry",
                    v.name
                ));
            }
        }
    }
    for (file, name, _) in ALL_REALMS_SITES {
        if !passes.iter().any(|(f, n)| f == file && n == name) {
            findings.push(format!(
                "ALL_REALMS_SITES lists `{name}` in {file}, which no longer calls `key_view::{EVERY_REALM_PASS}`: \
                 remove the stale entry"
            ));
        }
    }
    for (v, n) in SYSTEM_VIEWS.iter().zip(&defined) {
        if *n != 1 {
            findings.push(format!(
                "`{}..)` must be defined exactly once in {KEY_VIEW_RS}, and is defined {n} time(s): a system \
                 view's constructor is the one its sites are reviewed against",
                v.defined
            ));
        }
    }
    if built != 1 {
        findings.push(format!(
            "`MaintenanceView::all_realms` must be called exactly once, in `{}` in {}, and is called there {built} \
             time(s)",
            ALL_REALMS_BUILT_BY.1, ALL_REALMS_BUILT_BY.0
        ));
    }
    format!(
        "system key views: {} reviewed site(s) of {} view(s), and {} pass(es) over every realm, each where it was \
         reviewed (fixtures found)",
        seen.len(),
        SYSTEM_VIEWS.len(),
        passes.len()
    )
}

/// The uses of `v` in `text`, the file `rel`, outside test code, comments
/// and literals: `(enclosing function, line)` of each one in a function not
/// reviewed for it, and the reviewed functions that make one.
fn system_view_calls(v: &SystemView, rel: &str, text: &str) -> (Vec<(String, usize)>, Vec<String>) {
    let mut unlisted = Vec::new();
    let mut listed: Vec<String> = Vec::new();
    for (func, n) in view_sites(text, v.name) {
        if v.sites.iter().any(|(file, name, _)| *file == rel && *name == func) {
            if !listed.contains(&func) {
                listed.push(func);
            }
        } else {
            unlisted.push((func, n));
        }
    }
    (unlisted, listed)
}

/// `(enclosing function, line)` of every path ending in the segment `name`
/// — `::name`, called or not, the path read whole across line breaks —
/// outside test code, comments, literals and `use` declarations, which
/// cannot import an associated function. A segment another follows,
/// `::name::`, is a module's, and is passed over. The line is the one the
/// name is on.
fn view_sites(text: &str, name: &str) -> Vec<(String, usize)> {
    let mut lines: Vec<(usize, String)> = Vec::new();
    let mut joined = String::new();
    let mut starts: Vec<usize> = Vec::new();
    let mut func = String::from("(file scope)");
    let mut in_use = false;
    for (n, raw) in non_test_lines(text) {
        let mut code = blank_literals(raw);
        if let Some(f) = fn_name(code.trim()) {
            func = f;
        }
        let t = code.trim_start();
        let t = t.strip_prefix("pub(crate) ").or_else(|| t.strip_prefix("pub ")).unwrap_or(t);
        if in_use || t.starts_with("use ") {
            in_use = !code.contains(';');
            code.clear();
        }
        starts.push(joined.len());
        joined.push_str(&code);
        joined.push('\n');
        lines.push((n, func.clone()));
    }
    let b = joined.as_bytes();
    let ident = |p: usize| b.get(p).is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_');
    let skip_space = |mut p: usize| {
        while b.get(p).is_some_and(u8::is_ascii_whitespace) {
            p += 1;
        }
        p
    };
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(k) = joined[from..].find("::") {
        let sep = from + k;
        from = sep + 2;
        let at = skip_space(sep + 2);
        let end = at + name.len();
        if !joined[at..].starts_with(name) || ident(end) || joined[skip_space(end)..].starts_with("::") {
            continue;
        }
        let (n, func) = &lines[starts.partition_point(|s| *s <= at) - 1];
        out.push((func.clone(), *n));
    }
    out
}

/// The lines of `text`, outside test code, comments and literals, that give
/// `MaintenanceView` another name: `MaintenanceView as …`, or a type alias
/// of it.
fn view_renames(text: &str) -> Vec<usize> {
    let mut out = Vec::new();
    for (n, raw) in non_test_lines(text) {
        let code = blank_literals(raw);
        let t = code.trim_start();
        let t = t.strip_prefix("pub(crate) ").or_else(|| t.strip_prefix("pub ")).unwrap_or(t);
        let aliased = t.starts_with("type ") && t.split_once('=').is_some_and(|(_, to)| to.contains("MaintenanceView"));
        if code.contains("MaintenanceView as ") || aliased {
            out.push(n);
        }
    }
    out
}

// ─── A statement reaches a log line only by its shape ───────────────────────

/// Where a statement's text is in hand and a print macro could write it: the
/// wire and the server, and the engine and the parser they hand it to.
const STATEMENT_PRINTERS: &[&str] = &[
    "crates/engram-bolt/src",
    "crates/engram-server/src",
    "crates/engram-graph/src",
    "crates/engram-cypher/src",
];

/// The one function that may print a statement, and its file. It writes a
/// `StatementLine`, which only a rendering of the statement — its shape, or
/// its escaped text where the configuration says so — can make.
const LOG_STATEMENT: (&str, &str) = ("crates/engram-bolt/src/statement_log.rs", "log_statement");

/// The macros that write a line to stdout, stderr or the log sink. The
/// `log_*` four belong to `engram_observe`: what `eprintln!` became where a
/// library may not write to the stderr of the process that embeds it. They
/// take what `eprintln!` took, so every rule a print macro is held to holds
/// for them.
const PRINT_MACROS: &[&str] = &[
    "eprintln",
    "println",
    "eprint",
    "print",
    "log_line",
    "log_warn",
    "log_error",
    "log_debug",
];

/// No print macro in [`STATEMENT_PRINTERS`] formats a statement, outside
/// [`LOG_STATEMENT`] (remediation gate G9). A statement is the client's text:
/// its literals are user data, and a control character in it forges the
/// log's next line — the posture review found the resident-set growth report
/// and the trace diagnostics writing both, raw. In the wire and the server
/// such a line goes through `log_statement`, which names the statement by its
/// shape and escapes it; the engine and the parser, which it cannot reach,
/// print no statement at all.
///
/// "Formats a statement" is read from the code, not from prose: an argument
/// that is an identifier naming one — `query`, `statement`, `stmt`, `cypher`,
/// or a name ending in one (`raw_query`) or in `text` beside one
/// (`query_text`) — or such a name as an inline `{query}` argument of the
/// format string. A name a `let` in the same function binds from such an
/// expression — `let shown = query.chars()…`, `let line = format!("RUN
/// {query}")` — is one too. A word in a string's prose, a comment, a string
/// that only spells a macro, and test code are none of those, and a name that
/// merely starts with one (`statement_timeout_ms`) is not one either, nor is
/// a path's crate or module (`engram_cypher::escape_for_log`). What
/// the rule cannot see is a statement that reaches a name otherwise — a
/// parameter, a field, another function's return; the review of such a copy
/// is what `log_statement`'s name is for. The rule proves itself on a fixture
/// first.
fn statements_reach_logs_only_by_their_shape(root: &Path, findings: &mut Vec<String>) -> String {
    const FIXTURE: &str = concat!(
        "fn serve(query: &str, stmt: &Stmt, n: u64) {\n",
        "    eprintln!(\"[bolt] RUN {}\", query);\n",
        "    eprintln!(\"[bolt] RUN {query}\");\n",
        "    println!(\n",
        "        \"parsed {:?}\",\n",
        "        self.raw_stmt\n",
        "    );\n",
        "    eprint!(r#\"{statement_text}\"#);\n",
        "    let shown: String = query.chars().take(200).collect();\n",
        "    eprintln!(\"[trace] {}\", shown.replace('\\n', \" \"));\n",
        "    let line = format!(\"RUN {query}\");\n",
        "    eprintln!(\"{line}\");\n",
        "    let rows = n + 1;\n",
        "    eprintln!(\"{rows} rows\");\n",
        "    eprintln!(\"a statement ran on conn {n}: the \\\n",
        "               query is not shown {}\", n);\n",
        "    eprintln!(\"{} statements, timeout {}\", n, cfg.statement_timeout_ms);\n",
        "    eprintln!(\"{{query}} is a placeholder, {}\", '\"');\n",
        "    let name = |v: &str| engram_cypher::escape_for_log(v);\n",
        "    eprintln!(\"[plan] {} {}\", name(\"a\"), engram_cypher::escape_for_log(\"b\"));\n",
        "    // eprintln!(\"{query}\");\n",
        "    /* eprintln!(\"{}\", query); */\n",
        "    let s = \"eprintln!(query)\";\n",
        "    log_statement(&StatementLine::new(\"[bolt] \", query, form, 200));\n",
        "}\n",
        "fn log_statement(line: &StatementLine) {\n",
        "    eprintln!(\"{}\", line.statement);\n",
        "}\n",
        "fn other(shown: &str) { eprintln!(\"{shown}\"); }\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    fn t(query: &str) { eprintln!(\"{query}\"); }\n",
        "}\n",
    );
    let found = statement_prints(FIXTURE, Some(LOG_STATEMENT.1));
    if found != [2, 3, 4, 8, 10, 12] {
        findings.push(format!(
            "the statement-logging rule found {found:?} in its fixture, where a statement is \
             printed on lines 2, 3, 4, 8, 10 and 12 and nowhere else: it would certify nothing"
        ));
    }
    let mut files = Vec::new();
    for dir in STATEMENT_PRINTERS {
        crate::rust_files(&root.join(dir), &mut files);
    }
    let (mut scanned, mut prints, mut defined, mut sites) = (0usize, 0usize, false, Vec::new());
    for f in &files {
        let rel = rel(root, f);
        let Ok(text) = fs::read_to_string(f) else {
            continue;
        };
        scanned += 1;
        let home = rel == LOG_STATEMENT.0;
        if home {
            defined = text.contains(&format!("pub fn {}(", LOG_STATEMENT.1));
        }
        prints += print_macro_count(&text);
        let exempt = home.then_some(LOG_STATEMENT.1);
        sites.extend(statement_prints(&text, exempt).into_iter().map(|n| format!("{rel}:{n}")));
    }
    if !defined {
        findings.push(format!(
            "no `pub fn {}(` in {}: the one function allowed to print a statement was renamed or \
             moved, so the rule exempts a name nothing has. Update LOG_STATEMENT.",
            LOG_STATEMENT.1, LOG_STATEMENT.0
        ));
    }
    if !sites.is_empty() {
        findings.push(format!(
            "a print macro formats a statement at {sites:?}: its literals and control characters \
             would reach the log as the client sent them. In engram-bolt or engram-server write \
             the line with `engram_bolt::log_statement(&StatementLine::new(head, query, form, \
             limit))`, which names the statement by its shape; in engram-graph or engram-cypher \
             print what the plan knows — a bound name, escaped with \
             `engram_cypher::escape_for_log` — and never the statement."
        ));
    }
    format!(
        "statement logging: {prints} print macro(s) across {scanned} file(s) of the wire, the \
         server, the engine and the parser, {} formatting a statement outside {} (fixture found)",
        sites.len(),
        LOG_STATEMENT.1
    )
}

/// Whether an identifier names a statement: its last `_`-separated word is
/// `query`, `statement`, `stmt` or `cypher`, or it is `text` beside one.
fn names_a_statement(ident: &str) -> bool {
    const NOUNS: [&str; 4] = ["query", "statement", "stmt", "cypher"];
    let words: Vec<String> = ident
        .split('_')
        .filter(|w| !w.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    match words.last().map(String::as_str) {
        Some(last) if NOUNS.contains(&last) => true,
        Some("text") => words.iter().any(|w| NOUNS.contains(&w.as_str())),
        _ => false,
    }
}

/// A token of Rust source, as far as the statement rule needs one: comments
/// and whitespace are dropped, a string literal keeps its contents.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum RustToken {
    Ident(String),
    Str(String),
    Punct(char),
}

/// `text`'s tokens with the line each starts on. Strings (normal, raw and
/// byte, across lines), character literals, lifetimes, and line and nested
/// block comments are lexed as Rust lexes them — a per-line scan reads a
/// continued string's second line as code.
pub(crate) fn rust_tokens(text: &str) -> Vec<(RustToken, usize)> {
    let c: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let (mut i, mut line) = (0usize, 1usize);
    let ident_char = |ch: char| ch.is_alphanumeric() || ch == '_';
    while i < c.len() {
        let ch = c[i];
        let at = line;
        if ch == '\n' {
            line += 1;
            i += 1;
        } else if ch.is_whitespace() {
            i += 1;
        } else if ch == '/' && c.get(i + 1) == Some(&'/') {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
        } else if ch == '/' && c.get(i + 1) == Some(&'*') {
            let mut depth = 0usize;
            while i < c.len() {
                if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    if c[i] == '\n' {
                        line += 1;
                    }
                    i += 1;
                }
            }
        } else if ch == '"' {
            let (s, next) = cooked_string(&c, i + 1, &mut line);
            out.push((RustToken::Str(s), at));
            i = next;
        } else if ch == '\'' {
            // A character literal — `'x'`, `'\n'`, `'\u{1b}'`, `'"'` — or a
            // lifetime, which has no closing quote.
            if c.get(i + 1) == Some(&'\\') {
                // Past the quote, the backslash and the escaped character
                // (which may itself be a quote), then to the closing quote.
                i += 3;
                while i < c.len() && c[i] != '\'' {
                    i += 1;
                }
                i += 1;
            } else if c.get(i + 2) == Some(&'\'') {
                i += 3;
            } else {
                i += 1;
            }
        } else if ident_char(ch) && !ch.is_ascii_digit() {
            let start = i;
            while i < c.len() && ident_char(c[i]) {
                i += 1;
            }
            let word: String = c[start..i].iter().collect();
            // A raw or byte string's prefix: `r"…"`, `r#"…"#`, `b"…"`, `br"…"`.
            let raw = matches!(word.as_str(), "r" | "br" | "cr");
            if raw && matches!(c.get(i), Some('"') | Some('#')) {
                let mut hashes = 0usize;
                while c.get(i) == Some(&'#') {
                    hashes += 1;
                    i += 1;
                }
                if c.get(i) == Some(&'"') {
                    i += 1;
                    let start = i;
                    loop {
                        if i >= c.len() {
                            break;
                        }
                        if c[i] == '"' && (1..=hashes).all(|k| c.get(i + k) == Some(&'#')) {
                            break;
                        }
                        if c[i] == '\n' {
                            line += 1;
                        }
                        i += 1;
                    }
                    out.push((RustToken::Str(c[start..i.min(c.len())].iter().collect()), at));
                    i += 1 + hashes;
                    continue;
                }
            }
            if matches!(word.as_str(), "b" | "c") && c.get(i) == Some(&'"') {
                let (s, next) = cooked_string(&c, i + 1, &mut line);
                out.push((RustToken::Str(s), at));
                i = next;
                continue;
            }
            out.push((RustToken::Ident(word), at));
        } else if ch.is_ascii_digit() {
            while i < c.len() && ident_char(c[i]) {
                i += 1;
            }
        } else {
            out.push((RustToken::Punct(ch), at));
            i += 1;
        }
    }
    out
}

/// A `"…"` string's contents from `from` (just past the opening quote), and
/// the index past its closing quote.
fn cooked_string(c: &[char], from: usize, line: &mut usize) -> (String, usize) {
    let mut i = from;
    let mut s = String::new();
    while i < c.len() && c[i] != '"' {
        if c[i] == '\\' && i + 1 < c.len() {
            s.push(c[i]);
            i += 1;
        }
        if c[i] == '\n' {
            *line += 1;
        }
        s.push(c[i]);
        i += 1;
    }
    (s, i + 1)
}

/// `tokens` with every `#[cfg(test)]` item removed.
fn without_test_items(tokens: Vec<(RustToken, usize)>) -> Vec<(RustToken, usize)> {
    use RustToken::{Ident, Punct};
    let is = |t: Option<&(RustToken, usize)>, want: &RustToken| t.is_some_and(|(k, _)| k == want);
    let mut out = Vec::with_capacity(tokens.len());
    let mut i = 0;
    while i < tokens.len() {
        let cfg_test = is(tokens.get(i), &Punct('#'))
            && is(tokens.get(i + 1), &Punct('['))
            && is(tokens.get(i + 2), &Ident("cfg".into()))
            && is(tokens.get(i + 3), &Punct('('))
            && is(tokens.get(i + 4), &Ident("test".into()))
            && is(tokens.get(i + 5), &Punct(')'))
            && is(tokens.get(i + 6), &Punct(']'));
        if !cfg_test {
            out.push(tokens[i].clone());
            i += 1;
            continue;
        }
        // The item: further attributes, then up to a `;` or through the
        // block, whichever closes it at its own depth.
        i += 7;
        let mut depth = 0i64;
        while i < tokens.len() {
            match tokens[i].0 {
                Punct('(') | Punct('[') => depth += 1,
                Punct(')') | Punct(']') => depth -= 1,
                Punct(';') if depth == 0 => {
                    i += 1;
                    break;
                }
                Punct('{') if depth == 0 => {
                    i = matching(&tokens, i) + 1;
                    break;
                }
                Punct('{') => depth += 1,
                Punct('}') => depth -= 1,
                _ => {}
            }
            i += 1;
        }
    }
    out
}

/// The index of the bracket closing the one at `open`.
pub(crate) fn matching(tokens: &[(RustToken, usize)], open: usize) -> usize {
    let mut depth = 0i64;
    for (i, (t, _)) in tokens.iter().enumerate().skip(open) {
        match t {
            RustToken::Punct('(' | '[' | '{') => depth += 1,
            RustToken::Punct(')' | ']' | '}') => {
                depth -= 1;
                if depth == 0 {
                    return i;
                }
            }
            _ => {}
        }
    }
    tokens.len().saturating_sub(1)
}

/// How many print macros `text`'s non-test code invokes.
fn print_macro_count(text: &str) -> usize {
    let tokens = without_test_items(rust_tokens(text));
    (0..tokens.len()).filter(|&i| print_macro_at(&tokens, i)).count()
}

/// Whether a print macro is invoked at `i`: its name, `!`, an opening bracket.
fn print_macro_at(tokens: &[(RustToken, usize)], i: usize) -> bool {
    matches!(&tokens[i].0, RustToken::Ident(n) if PRINT_MACROS.contains(&n.as_str()))
        && matches!(tokens.get(i + 1), Some((RustToken::Punct('!'), _)))
        && matches!(tokens.get(i + 2), Some((RustToken::Punct('(' | '[' | '{'), _)))
}

/// The line of every print macro in `text`'s non-test code that formats a
/// statement ([`names_a_statement`]) — outside the function `exempt`, when
/// given.
fn statement_prints(text: &str, exempt: Option<&str>) -> Vec<usize> {
    let tokens = without_test_items(rust_tokens(text));
    // The exempt function's body, as a token range.
    let mut skip = None;
    if let Some(name) = exempt {
        for i in 0..tokens.len().saturating_sub(1) {
            if tokens[i].0 == RustToken::Ident("fn".into()) && tokens[i + 1].0 == RustToken::Ident(name.into()) {
                if let Some(open) = (i..tokens.len()).find(|&j| tokens[j].0 == RustToken::Punct('{')) {
                    skip = Some(open..=matching(&tokens, open));
                }
                break;
            }
        }
    }
    // Names bound, in the function being read, from an expression that names
    // a statement — `let shown = query.chars()…` — so a statement copied into
    // a local is still one. Cleared at each `fn`.
    let mut copies: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        match &tokens[i].0 {
            RustToken::Ident(k) if k == "fn" => copies.clear(),
            RustToken::Ident(k) if k == "let" => {
                // Read as a print's arguments are: `format!("RUN {query}")`
                // copies the statement as surely as `query.clone()`.
                if let Some((name, rhs)) = let_binding(&tokens, i) {
                    if names_a_statement_in(rhs, &copies) {
                        copies.insert(name);
                    }
                }
            }
            _ => {}
        }
        if skip.as_ref().is_some_and(|r| r.contains(&i)) || !print_macro_at(&tokens, i) {
            i += 1;
            continue;
        }
        let close = matching(&tokens, i + 2);
        if names_a_statement_in(&tokens[i + 3..close], &copies) {
            out.push(tokens[i].1);
        }
        i = close + 1;
    }
    out
}

/// Whether `span` — a print's arguments, or a `let`'s expression — names a
/// statement: an identifier that is one ([`names_a_statement`]) or a copy of
/// one in `copies`, or such a name as a string's inline argument. An
/// identifier followed by `::` is a path's crate, module or type
/// (`engram_cypher::escape_for_log`), never a value, so it names none.
fn names_a_statement_in(span: &[(RustToken, usize)], copies: &std::collections::BTreeSet<String>) -> bool {
    let statement = |n: &str| names_a_statement(n) || copies.contains(n);
    span.iter().enumerate().any(|(j, (t, _))| match t {
        RustToken::Ident(n) => {
            let path = matches!(span.get(j + 1), Some((RustToken::Punct(':'), _)))
                && matches!(span.get(j + 2), Some((RustToken::Punct(':'), _)));
            !path && statement(n)
        }
        RustToken::Str(s) => inline_arguments(s).iter().any(|a| statement(a)),
        RustToken::Punct(_) => false,
    })
}

/// The name a `let` at `at` binds — a plain identifier, `mut` or not — and
/// the tokens of the expression it is bound to, up to the `;` that ends it.
/// `None` for a destructuring pattern or a `let` with no `=`.
fn let_binding(tokens: &[(RustToken, usize)], at: usize) -> Option<(String, &[(RustToken, usize)])> {
    let mut i = at + 1;
    if tokens.get(i).is_some_and(|(t, _)| *t == RustToken::Ident("mut".into())) {
        i += 1;
    }
    let RustToken::Ident(name) = &tokens.get(i)?.0 else {
        return None;
    };
    // A plain binding is followed by its type or its `=`; `Some(x)` is not one.
    if !matches!(tokens.get(i + 1), Some((RustToken::Punct(':' | '='), _))) {
        return None;
    }
    let eq = (i + 1..tokens.len()).find(|&j| tokens[j].0 == RustToken::Punct('='))?;
    let mut depth = 0i64;
    let mut end = eq + 1;
    while end < tokens.len() {
        match tokens[end].0 {
            RustToken::Punct('(' | '[' | '{') => depth += 1,
            RustToken::Punct(')' | ']' | '}') => depth -= 1,
            RustToken::Punct(';') if depth <= 0 => break,
            _ => {}
        }
        if depth < 0 {
            break;
        }
        end += 1;
    }
    Some((name.clone(), &tokens[eq + 1..end]))
}

/// The inline arguments of a format string — `x` in `{x}` and `{x:?}` —
/// with `{{` and `}}` read as the literal braces they are.
fn inline_arguments(s: &str) -> Vec<&str> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'{' if b.get(i + 1) == Some(&b'{') => i += 2,
            b'}' if b.get(i + 1) == Some(&b'}') => i += 2,
            b'{' => {
                let start = i + 1;
                let mut j = start;
                while j < b.len() && b[j] != b'}' && b[j] != b':' {
                    j += 1;
                }
                out.push(s[start..j].trim());
                i = j;
            }
            _ => i += 1,
        }
    }
    out
}

// ─── A client's text reaches a line only escaped ────────────────────────────

/// A fixture for [`client_text_formats`]: a `ClientText` formatted raw on
/// lines 2, 3, 4, 9, 10, 12, 26, 31 and 33 — its raw text, by method or by
/// path, a copy of it, a typed binding or field formatted bare — and nowhere
/// else.
const CLIENT_TEXT_FIXTURE: &str = concat!(
    "fn serve(agent: &ClientText, who: Option<ClientText>, n: u64) {\n",
    "    eprintln!(\"[bolt] agent {}\", agent.as_raw());\n",
    "    log_line!(\"agent {agent:?}\");\n",
    "    log_warn!(\n",
    "        \"who {:?}\",\n",
    "        who\n",
    "    );\n",
    "    let shown = agent.as_raw().to_string();\n",
    "    log_debug!(\"{shown}\");\n",
    "    let line = format!(\"conn {n} agent {}\", agent.as_raw());\n",
    "    let t = ClientText::new(\"x\");\n",
    "    write!(out, \"{:?}\", t);\n",
    "    eprintln!(\"[bolt] agent {}\", agent.escaped());\n",
    "    log_line!(\"{} {}\", n, engram_observe::escape_for_log(agent.as_raw()));\n",
    "    if agent.as_raw() == \"x\" { eprintln!(\"matched on conn {n}\"); }\n",
    "    let ok = agent.escaped().to_string();\n",
    "    eprintln!(\"{ok}\");\n",
    "    let _ = who.as_ref().map(ClientText::escaped);\n",
    "    // eprintln!(\"{}\", agent.as_raw());\n",
    "    let s = \"eprintln!(agent.as_raw())\";\n",
    "}\n",
    "struct Session {\n",
    "    user_agent: Option<ClientText>,\n",
    "}\n",
    "impl Session {\n",
    "    fn raw(&self) { eprintln!(\"{:?}\", self.user_agent); }\n",
    "    fn shown(&self) { if let Some(a) = &self.user_agent { eprintln!(\"{}\", a.escaped()); } }\n",
    "}\n",
    "fn caller() {\n",
    "    let c = current_caller();\n",
    "    log_line!(\"principal={}\", c.principal.as_ref().map(ClientText::as_raw).unwrap_or(\"-\"));\n",
    "    let p = c.principal.as_ref().map(engram_observe::ClientText::as_raw);\n",
    "    log_debug!(\"{p:?}\");\n",
    "    log_line!(\"principal={}\", escape_for_log(c.principal.as_ref().map_or(\"-\", ClientText::as_raw)));\n",
    "    if c.principal.as_ref().map(ClientText::as_raw) == Some(\"x\") { eprintln!(\"matched\"); }\n",
    "}\n",
    "#[cfg(test)]\n",
    "mod tests {\n",
    "    fn t(a: &ClientText) { eprintln!(\"{}\", a.as_raw()); }\n",
    "}\n",
);

/// The lines of [`CLIENT_TEXT_FIXTURE`] that format a client's text raw.
const CLIENT_TEXT_FIXTURE_SITES: &[usize] = &[2, 3, 4, 9, 10, 12, 26, 31, 33];

/// Where `ClientText` and its escape are defined: the one file whose code
/// formats a client's text as it came, to escape it.
const CLIENT_TEXT_HOME: &str = "crates/engram-observe/src/client_text.rs";

/// The macros that build or write formatted text without printing it: a
/// line is made with them before a print macro writes it, so a client's
/// text formatted by one is as far into a line as a printed one.
const FORMAT_MACROS: &[&str] = &["format", "format_args", "write", "writeln", "panic"];

/// No print or format macro in a crate's code formats a `ClientText` other
/// than through `ClientText::escaped`, or its raw text other than as
/// `escape_for_log`'s argument (remediation gate G9). A client's text — a
/// principal's name, a driver's user agent, a name a statement chose — is the
/// client's to choose byte for byte, and a control character in it forges
/// the log's next line. `ClientText` has no `Display`, so the compiler
/// refuses one formatted with `{}`; what it cannot refuse is the type's raw
/// text taken out (`as_raw`) and formatted, or the type formatted through
/// `Debug`, and those are what this rule finds.
///
/// "Formats a client's text" is read from the code: a macro argument that
/// takes the raw text — `.as_raw()`, or the accessor by its path,
/// `.map(ClientText::as_raw)` — or is — or names inline, as `{agent:?}` — a binding or
/// field this file declares with a type naming `ClientText`, or a `let`
/// binds from `ClientText::…`, other than followed by `.escaped()`; or a name
/// a `let` in the same function bound from such an expression. Test code is
/// none of those. What the rule cannot see is a `ClientText` reaching a name
/// otherwise — a closure's argument, a pattern — and its `Debug`, which is
/// escaped too, is what holds there. The rule proves itself on a fixture
/// first.
fn client_text_reaches_lines_only_escaped(root: &Path, findings: &mut Vec<String>) -> String {
    let found = client_text_formats(CLIENT_TEXT_FIXTURE);
    if found != CLIENT_TEXT_FIXTURE_SITES {
        findings.push(format!(
            "the client-text rule found {found:?} in its fixture, where a client's text is formatted raw on \
             lines {CLIENT_TEXT_FIXTURE_SITES:?} and nowhere else: it would certify nothing"
        ));
    }
    let mut files = Vec::new();
    crate::rust_files(&root.join("crates"), &mut files);
    let (mut scanned, mut macros, mut defined, mut sites) = (0usize, 0usize, false, Vec::new());
    for f in &files {
        let rel = rel(root, f);
        // A crate's own code: its tests, benches and examples are not.
        if rel.split('/').nth(2) != Some("src") {
            continue;
        }
        let Ok(text) = fs::read_to_string(f) else {
            continue;
        };
        if rel == CLIENT_TEXT_HOME {
            defined = ["pub struct ClientText(", "pub fn escaped(", "pub fn as_raw(", "pub fn escape_for_log("]
                .iter()
                .all(|d| text.contains(d));
            continue;
        }
        scanned += 1;
        let tokens = without_test_items(rust_tokens(&text));
        macros += (0..tokens.len()).filter(|&i| format_macro_at(&tokens, i)).count();
        sites.extend(client_text_formats(&text).into_iter().map(|n| format!("{rel}:{n}")));
    }
    if !defined {
        findings.push(format!(
            "{CLIENT_TEXT_HOME} no longer defines `ClientText`, `escaped`, `as_raw` and `escape_for_log`: the \
             client-text rule looks for names nothing has. Update CLIENT_TEXT_HOME and the rule."
        ));
    }
    if !sites.is_empty() {
        findings.push(format!(
            "a print or format macro formats a client's text raw at {sites:?}: a control character in it would \
             forge the log's next line. Format a `ClientText` as `.escaped()`, and pass its raw text only to \
             `engram_observe::escape_for_log`."
        ));
    }
    format!(
        "client text: {macros} print or format macro(s) across {scanned} file(s), {} formatting a client's text \
         raw (fixture found)",
        sites.len()
    )
}

/// Whether a print or format macro is invoked at `i`.
fn format_macro_at(tokens: &[(RustToken, usize)], i: usize) -> bool {
    matches!(&tokens[i].0, RustToken::Ident(n) if PRINT_MACROS.contains(&n.as_str()) || FORMAT_MACROS.contains(&n.as_str()))
        && matches!(tokens.get(i + 1), Some((RustToken::Punct('!'), _)))
        && matches!(tokens.get(i + 2), Some((RustToken::Punct('(' | '[' | '{'), _)))
}

/// The line of every print or format macro in `text`'s non-test code that
/// formats a client's text raw.
fn client_text_formats(text: &str) -> Vec<usize> {
    let tokens = without_test_items(rust_tokens(text));
    let typed = client_text_names(&tokens);
    // Names bound, in the function being read, from the raw text — `let
    // shown = agent.as_raw()…` — so the raw text copied into a local is still
    // found. Cleared at each `fn`.
    let mut copies: BTreeSet<String> = BTreeSet::new();
    let mut out = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        match &tokens[i].0 {
            RustToken::Ident(k) if k == "fn" => copies.clear(),
            RustToken::Ident(k) if k == "let" => {
                if let Some((name, rhs)) = let_binding(&tokens, i) {
                    if formats_client_text(rhs, &typed, &copies) {
                        copies.insert(name);
                    }
                }
            }
            _ => {}
        }
        if !format_macro_at(&tokens, i) {
            i += 1;
            continue;
        }
        let close = matching(&tokens, i + 2);
        if formats_client_text(&tokens[i + 3..close], &typed, &copies) {
            out.push(tokens[i].1);
        }
        i = close + 1;
    }
    out
}

/// The names `tokens` declare as a `ClientText`: a parameter, a field or a
/// `let` whose type names it (`agent: &ClientText`, `user_agent:
/// Option<ClientText>`), and a `let` bound from one of its constructors
/// (`let t = ClientText::new(…)`).
fn client_text_names(tokens: &[(RustToken, usize)]) -> BTreeSet<String> {
    use RustToken::{Ident, Punct};
    let is_punct = |j: usize, c: char| matches!(tokens.get(j), Some((Punct(p), _)) if *p == c);
    let mut names = BTreeSet::new();
    for i in 0..tokens.len() {
        let Ident(name) = &tokens[i].0 else {
            continue;
        };
        // `name: Type`, not a path's `a::b`.
        if is_punct(i + 1, ':') && !is_punct(i + 2, ':') && !(i > 0 && is_punct(i - 1, ':')) {
            let mut depth = 0i64;
            for (t, _) in &tokens[i + 2..] {
                match t {
                    Punct('(' | '[' | '<') => depth += 1,
                    Punct(')' | ']' | '>') => {
                        depth -= 1;
                        if depth < 0 {
                            break;
                        }
                    }
                    Punct(',' | '=' | ';' | '{' | '}') if depth == 0 => break,
                    Ident(t) if t == "ClientText" => {
                        names.insert(name.clone());
                        break;
                    }
                    _ => {}
                }
            }
        }
        if name == "let" {
            if let Some((bound, rhs)) = let_binding(tokens, i) {
                if matches!(rhs.first(), Some((Ident(t), _)) if t == "ClientText") {
                    names.insert(bound);
                }
            }
        }
    }
    names
}

/// Whether `span` — a macro's arguments, or a `let`'s expression — formats a
/// client's text raw: `as_raw` — called, or named by its path to be mapped —
/// outside `escape_for_log(…)`, a copy of the raw text, or a name in `typed`
/// — bare or as a string's inline argument — not followed by `.escaped()`.
fn formats_client_text(span: &[(RustToken, usize)], typed: &BTreeSet<String>, copies: &BTreeSet<String>) -> bool {
    use RustToken::{Ident, Punct, Str};
    let is_punct = |j: usize, c: char| matches!(span.get(j), Some((Punct(p), _)) if *p == c);
    let is_ident = |j: usize, w: &str| matches!(span.get(j), Some((Ident(n), _)) if n == w);
    let mut j = 0;
    while j < span.len() {
        match &span[j].0 {
            // The escape's argument is what the escape is for.
            Ident(n) if n == "escape_for_log" && is_punct(j + 1, '(') => {
                j = matching(span, j + 1) + 1;
                continue;
            }
            // `agent.as_raw()`, and `ClientText::as_raw` as a `map`'s
            // function: either way the raw text is what the line formats.
            Ident(n) if n == "as_raw" => return true,
            Ident(n) if copies.contains(n) => return true,
            Ident(n)
                if typed.contains(n)
                    && !(is_punct(j + 1, ':') && is_punct(j + 2, ':'))
                    && !(is_punct(j + 1, '.') && is_ident(j + 2, "escaped")) =>
            {
                return true;
            }
            Str(s) if inline_arguments(s).iter().any(|a| typed.contains(*a) || copies.contains(*a)) => return true,
            _ => {}
        }
        j += 1;
    }
    false
}

// ─── Secrets leave their types only where listed ────────────────────────────

/// Each secret-bearing type's one deliberate exit — `(method, what it hands
/// out, the crate that defines it, whether calls inside that crate are listed
/// too)`. Every call the scan sees is a decision [`SECRET_EXIT_CALLERS`]
/// records. A `Secret`'s exits are the cipher's working parts inside
/// engram-crypto, used throughout it, so the scan starts at its border. A
/// share, an unlock key and the bootstrap token have one reason to leave
/// their types, their file writer, so a call anywhere else — a log line in
/// their own crate included — is one the list must name.
const SECRET_EXITS: &[(&str, &str, &str, bool)] = &[
    ("expose", "a Secret's plaintext, or a KeyMaterial's key bytes", "crates/engram-crypto/", false),
    ("into_exposed", "a Secret's plaintext, unwrapped", "crates/engram-crypto/", false),
    ("expose_hex", "a keystore Share or UnlockKey", "crates/engram-keystore/", true),
    ("expose_token", "the bootstrap token", "crates/engram-authz/", true),
];

/// Every non-test call of a [`SECRET_EXITS`] method the scan sees: `(file,
/// method, calls, why)`. None writes to a log: the plaintext goes to a
/// decoder, a comparison, a custodian's wrap — or, for unlock material and
/// the bootstrap token, the one owner-only file each is delivered in.
const SECRET_EXIT_CALLERS: &[(&str, &str, usize, &str)] = &[
    (
        "crates/engram-keystore/src/lib.rs",
        "expose_hex",
        2,
        "write_shares, the share-file writer of create_split and change_unlock_to_split, and \
         enrol's unlock-file writer, both through write_owner_only: one owner-only file per share, \
         and the file unlock source's key",
    ),
    (
        "crates/engram-server/src/auth.rs",
        "expose_token",
        1,
        "the bootstrap token's file writer: owner-only, and only its path is logged",
    ),
    (
        "crates/engram-sim/src/lib.rs",
        "expose_token",
        2,
        "the simulation presents the tokens it armed as LOGON passwords",
    ),
    (
        "crates/engram-sim/src/lib.rs",
        "expose",
        3,
        "the simulation compares what a seal opened to what it sealed",
    ),
    (
        "crates/engram-audit/src/log.rs",
        "expose",
        1,
        "an audit record opened under the audit key, decoded into the record",
    ),
    (
        "crates/engram-blob/src/chunks.rs",
        "expose",
        2,
        "a blob's chunks, sealed and opened piece by piece",
    ),
    (
        "crates/engram-graph/src/columns.rs",
        "expose",
        3,
        "an encrypted column's value, opened for a session allowed to decrypt it, by DECRYPT FORCE into the clear, and by a reseal straight into its seal under the key's new generation",
    ),
    (
        "crates/engram-store/src/at_rest.rs",
        "into_exposed",
        1,
        "the store's own value, opened off disk into the memory it is served from",
    ),
    (
        "crates/engram-store/src/at_rest.rs",
        "expose",
        1,
        "a wide record's chunks, opened off disk for the properties a projected read asks, copied into the memory \
         they are served from (ledger L-2338)",
    ),
    (
        "crates/engram-bao/src/transit.rs",
        "expose",
        1,
        "a tenant key's material, handed to OpenBao Transit to wrap",
    ),
    (
        "crates/engram-server/src/auth.rs",
        "expose",
        1,
        "the local accounts' known addresses, opened under the server's own key into the decoder that reads them \
         back at the start",
    ),
    (
        "crates/engram-server/src/export.rs",
        "into_exposed",
        1,
        "a sealed export's record, opened under the graph's key for the key holder who asked (open-export), \
         printed to standard output or written to the new owner-only file --out names, outside the data directory",
    ),
];

/// Calls of the [`SECRET_EXITS`] methods in non-test code — outside their
/// home crates, and inside them for the exits whose every call is listed —
/// agree with [`SECRET_EXIT_CALLERS`], and each exit is still defined where
/// the list says, or the scan would be looking for a name nothing has. The
/// scan proves itself on a fixture first.
fn secret_exits_are_listed(root: &Path, findings: &mut Vec<String>) -> String {
    const FIXTURE: &str = concat!(
        "fn deliver(t: &BootstrapToken, s: &Share) {\n",
        "    write(path, t.expose_token());\n",
        "    let read = Share::expose_hex;\n",
        "    let x = s.expose_hex_digits();\n",
        "    let y = \"t.expose_token()\";\n",
        "    // t.expose_token()\n",
        "    fn expose_token(&self) {}\n",
        "    f.write_all(t.expose_token().as_bytes())?; eprintln!(\"{}\", t.expose_token());\n",
        "}\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    fn t() { let _ = tok.expose_token(); }\n",
        "}\n",
    );
    let found = (exit_calls(FIXTURE, "expose_token"), exit_calls(FIXTURE, "expose_hex"));
    if found != (vec![2, 8, 8], vec![3]) {
        findings.push(format!(
            "the secret-exit rule found {found:?} in its fixture, where the token is exposed on \
             line 2 and twice on line 8, and a share on line 3: it would certify nothing"
        ));
    }
    let mut files = Vec::new();
    crate::rust_files(&root.join("crates"), &mut files);
    let mut calls: BTreeMap<(String, &str), usize> = BTreeMap::new();
    let mut defined: BTreeMap<&str, bool> = BTreeMap::new();
    let mut scanned = 0usize;
    for f in &files {
        let rel = rel(root, f);
        if !rel.contains("/src/") {
            continue;
        }
        let Ok(text) = fs::read_to_string(f) else {
            continue;
        };
        scanned += 1;
        for (method, _, home, home_listed) in SECRET_EXITS {
            if rel.starts_with(home) {
                if text.contains(&format!("pub fn {method}(")) {
                    defined.insert(method, true);
                }
                if !home_listed {
                    continue;
                }
            }
            let n = exit_calls(&text, method).len();
            if n > 0 {
                calls.insert((rel.clone(), *method), n);
            }
        }
    }
    for (method, what, home, _) in SECRET_EXITS {
        if !defined.contains_key(method) {
            findings.push(format!(
                "no `pub fn {method}(` in {home}: the exit for {what} was renamed or moved, so \
                 the secret-exit scan looks for a name nothing has. Update SECRET_EXITS."
            ));
        }
    }
    for ((file, method), n) in &calls {
        match SECRET_EXIT_CALLERS.iter().find(|(f, m, _, _)| f == file && m == method) {
            None => findings.push(format!(
                "UNLISTED SECRET EXIT: {file} calls `{method}` {n} time(s), which hands out {}. \
                 A secret leaves its type only where SECRET_EXIT_CALLERS in xtask/src/hygiene.rs \
                 says why — and never into a log line.",
                SECRET_EXITS.iter().find(|(m, _, _, _)| m == method).map_or("?", |(_, w, _, _)| *w)
            )),
            Some((_, _, listed, _)) if listed != n => findings.push(format!(
                "{file} calls `{method}` {n} time(s); SECRET_EXIT_CALLERS says {listed}. A new \
                 call is a new decision — list it."
            )),
            Some(_) => {}
        }
    }
    for (file, method, _, _) in SECRET_EXIT_CALLERS {
        if !calls.contains_key(&(file.to_string(), *method)) {
            findings.push(format!(
                "SECRET_EXIT_CALLERS lists {file} calling `{method}`, which it no longer does — \
                 remove it, so the list stays a description of the code."
            ));
        }
    }
    format!(
        "secret exits: {} call(s) of {} exit(s) across {scanned} source files, checked \
         against the list (fixture found)",
        calls.values().sum::<usize>(),
        SECRET_EXITS.len()
    )
}

/// The line of every call of `method` in `text`'s non-test code — `.method`
/// or `::method`, not a longer identifier, literals and comments excluded.
/// A line appears once per call on it: two exits on one line are two
/// decisions, and nothing makes the code put one call on a line.
fn exit_calls(text: &str, method: &str) -> Vec<usize> {
    let ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let mut out = Vec::new();
    for (n, line) in non_test_lines(text) {
        let code = blank_literals(line);
        let b = code.as_bytes();
        let calls = code
            .match_indices(method)
            .filter(|(at, _)| {
                let after = b.get(at + method.len()).is_none_or(|c| !ident(*c));
                let before = code[..*at].ends_with('.') || code[..*at].ends_with("::");
                after && before
            })
            .count();
        out.extend(std::iter::repeat_n(n, calls));
    }
    out
}

// ─── Statement text is parsed only where reviewed (ledger L-2388) ───────────

/// engram-cypher's entry points that turn text into a statement or an
/// expression a serving crate then runs: the parser's functions, and the
/// statement cache's methods (`StatementCache::parse_hinted`,
/// `parse_reporting`, and `parse`, which [`parse_calls`] knows by its shape: a
/// method call with an argument, as `str::parse` never is).
const STATEMENT_PARSERS: &[&str] = &[
    "parse_any",
    "parse_any_hinted",
    "parse_statement",
    "parse_expression",
    "parse_hinted",
    "parse_reporting",
    "parse",
];

/// The crates whose code serves statements: a statement parsed there runs.
const SERVING_SRC: &[&str] = &[
    "crates/engram-graph/src",
    "crates/engram-server/src",
    "crates/engram-bolt/src",
    "crates/engram/src",
    "crates/engram-capi/src",
];

/// Every call of a [`STATEMENT_PARSERS`] entry point in the serving crates'
/// non-test code: `(file, parser, calls, where its text comes from)`. A name
/// holding a backtick, which a parameter map stores today, ends a quoted
/// identifier wherever engram writes it into text it parses again, and runs
/// the rest of the name as statement text. So no serving code parses text it
/// built from a name: each parse here is of a client's own statement text, a
/// constant, or text built only through [`CYPHER_NAME_RENDERER`]'s quoting.
/// A new parse is a new decision: list it, saying where its text comes from.
const STATEMENT_PARSES: &[(&str, &str, usize, &str)] = &[
    (
        "crates/engram-bolt/src/database_names.rs",
        "parse_any",
        1,
        "the client's own statement, from past its EXPLAIN and with a space for each byte of its USE clauses: parsed \
         to tell whether it is refused, before its shape is written down, and never run",
    ),
    (
        "crates/engram-bolt/src/server.rs",
        "parse_hinted",
        1,
        "the client's RUN text, through the realm's statement cache: the server's main parse",
    ),
    (
        "crates/engram-bolt/src/server.rs",
        "parse_any_hinted",
        1,
        "the client's RUN text, where no statement cache serves it (none, or its realm's keys destroyed)",
    ),
    (
        "crates/engram-bolt/src/server.rs",
        "parse_any",
        1,
        "an InnerStatement procedure's statement (engram.snapshot.run), refused unless a literal or a parameter, \
         checked before the call runs it",
    ),
    (
        "crates/engram-graph/src/columns.rs",
        "parse_any",
        1,
        "engram.snapshot.run's statement, the same client-given text, for the column-flow check",
    ),
    (
        "crates/engram-graph/src/interp.rs",
        "parse_any_hinted",
        1,
        "engram.snapshot.run's statement as the procedure runs it (snapshot_procedure): the client-given text the \
         server accepted only as a literal or a parameter",
    ),
    (
        "crates/engram-graph/src/column_check_steps_tests.rs",
        "parse_statement",
        1,
        "a unit test's file, compiled for tests alone: the test's own text",
    ),
    (
        "crates/engram-graph/src/algo/build/model_tests.rs",
        "parse_statement",
        1,
        "a unit test's file, compiled for tests alone: the test's own text",
    ),
    (
        "crates/engram-graph/src/suffix_demands_tests.rs",
        "parse_statement",
        1,
        "a unit test's file, compiled for tests alone: the test's own text",
    ),
    (
        "crates/engram-graph/src/interp/match_paths_clause_tests.rs",
        "parse_statement",
        2,
        "a unit test's file, compiled for tests alone: the test's own text",
    ),
    (
        "crates/engram-graph/src/interp/match_paths_walk_tests.rs",
        "parse_any",
        1,
        "a unit test's file, compiled for tests alone: the test's own text",
    ),
    (
        "crates/engram-graph/src/algo/calls/room_tests.rs",
        "parse_expression",
        2,
        "a unit test's file, compiled for tests alone: the test's own text",
    ),
    (
        "crates/engram-server/src/embed/parts_tests.rs",
        "parse_any",
        1,
        "a unit test's file, compiled for tests alone: the test's own text",
    ),
    (
        "crates/engram-graph/src/interp.rs",
        "parse_statement",
        2,
        "anchor_attempts_for_test and may_claim_for_test, compiled only with the race-hooks feature: a test's own text",
    ),
];

/// The one place a serving crate writes a name into statement text: the
/// embedded library's typed operations, through `quoted`, which doubles a
/// backtick, as the lexer reads a doubled one as one of the name (ledger
/// L-2387).
const CYPHER_NAME_RENDERER: &str = "crates/engram/src/graph.rs";

/// Calls of the [`STATEMENT_PARSERS`] in the serving crates' non-test code
/// agree with [`STATEMENT_PARSES`], and [`CYPHER_NAME_RENDERER`]'s `quoted`
/// still handles a backtick. The scan proves itself on a fixture first.
fn statement_parses_are_listed(root: &Path, findings: &mut Vec<String>) -> String {
    const FIXTURE: &str = concat!(
        "fn f(text: &str) {\n",
        "    let s = engram_cypher::parse_any(&text);\n",
        "    let q = parse_statement(src).map_err(|e| e.to_string())?; let e = parse_expression(x);\n",
        "    // parse_any(x)\n",
        "    let t = \"parse_any(x)\";\n",
        "    let u = reparse_any(x); let v = parse_any_hinted(&query);\n",
        "    let c = cache.parse(scope, &t); let n = \"5\".parse::<u8>(); let m = s.parse();\n",
        "    let h = cache.parse_hinted(scope, &q); let r = cache.parse_reporting(scope, &q)?;\n",
        "}\n",
        "pub fn parse_any(src: &str) -> u8 { 0 }\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    fn t() { let _ = parse_any(\"MATCH (n) RETURN n\"); }\n",
        "}\n",
    );
    let found: Vec<(&str, Vec<usize>)> = STATEMENT_PARSERS.iter().map(|p| (*p, parse_calls(FIXTURE, p))).collect();
    let want = vec![
        ("parse_any", vec![2]),
        ("parse_any_hinted", vec![6]),
        ("parse_statement", vec![3]),
        ("parse_expression", vec![3]),
        ("parse_hinted", vec![8]),
        ("parse_reporting", vec![8]),
        ("parse", vec![7]),
    ];
    if found != want {
        findings.push(format!(
            "the statement-parse rule found {found:?} in its fixture, where the parsers are called on {want:?} and \
             nowhere else: it would certify nothing"
        ));
    }
    let mut files = Vec::new();
    crate::rust_files(&root.join("crates"), &mut files);
    let tests = test_module_files(root, &files);
    let mut calls: BTreeMap<(String, &str), usize> = BTreeMap::new();
    let (mut scanned, mut renderer) = (0usize, false);
    for f in &files {
        let rel = rel(root, f);
        if !SERVING_SRC.iter().any(|s| rel.starts_with(&format!("{s}/"))) || tests.contains(&rel) {
            continue;
        }
        let Ok(text) = fs::read_to_string(f) else {
            continue;
        };
        scanned += 1;
        if rel == CYPHER_NAME_RENDERER {
            renderer = text.contains("fn quoted(")
                && (text.contains("name.contains('`')") || text.contains("replace('`', \"``\")"));
        }
        for p in STATEMENT_PARSERS {
            let n = parse_calls(&text, p).len();
            if n > 0 {
                calls.insert((rel.clone(), *p), n);
            }
        }
    }
    if !renderer {
        findings.push(format!(
            "{CYPHER_NAME_RENDERER} no longer defines `quoted` refusing (or doubling) a backtick: the embedded \
             library's typed operations would write a name holding one into a statement, where it ends the quoted \
             identifier. Restore it, or update CYPHER_NAME_RENDERER and this rule."
        ));
    }
    for ((file, parser), n) in &calls {
        match STATEMENT_PARSES.iter().find(|(f, p, _, _)| f == file && p == parser) {
            None => findings.push(format!(
                "UNLISTED STATEMENT PARSE: {file} calls `{parser}` {n} time(s). A serving crate parses text only \
                 where STATEMENT_PARSES in xtask/src/hygiene.rs says where the text comes from: a client's own \
                 statement, a constant, or names quoted by {CYPHER_NAME_RENDERER} — never text built from a name \
                 (ledger L-2388)."
            )),
            Some((_, _, listed, _)) if listed != n => findings.push(format!(
                "{file} calls `{parser}` {n} time(s); STATEMENT_PARSES says {listed}. A new parse is a new \
                 decision — list it."
            )),
            Some(_) => {}
        }
    }
    for (file, parser, _, _) in STATEMENT_PARSES {
        if !calls.contains_key(&(file.to_string(), *parser)) {
            findings.push(format!(
                "STATEMENT_PARSES lists {file} calling `{parser}`, which it no longer does — remove it, so the list \
                 stays a description of the code."
            ));
        }
    }
    format!(
        "statement parses: {} call(s) of {} parser(s) across {scanned} serving source files, checked against the \
         list (fixture found)",
        calls.values().sum::<usize>(),
        STATEMENT_PARSERS.len()
    )
}

/// The line of every call of `parser` in `text`'s non-test code: the name as
/// a whole identifier, then `(`, not its definition (`fn parser(`). `parse`
/// alone is the statement cache's only as a method called with an argument —
/// `.parse(scope, text)` — since `str::parse` is called with none
/// (`.parse()`, `.parse::<T>()`). Read from the code's tokens, so a literal, a
/// comment or a raw string is never a call, and a `#[cfg(test)]` item is
/// skipped whole.
fn parse_calls(text: &str, parser: &str) -> Vec<usize> {
    let tokens = without_test_items(rust_tokens(text));
    let at = |j: usize| tokens.get(j).map(|(t, _)| t);
    (0..tokens.len())
        .filter(|&i| {
            matches!(&tokens[i].0, RustToken::Ident(n) if n == parser)
                && matches!(at(i + 1), Some(RustToken::Punct('(')))
                && !matches!(i.checked_sub(1).and_then(at), Some(RustToken::Ident(k)) if k == "fn")
                && (parser != "parse"
                    || (matches!(i.checked_sub(1).and_then(at), Some(RustToken::Punct('.')))
                        && !matches!(at(i + 2), Some(RustToken::Punct(')')))))
        })
        .map(|i| tokens[i].1)
        .collect()
}

/// The files `files` holds that are test modules: `#[cfg(test)]`, any further
/// attributes, then `mod name;` (or `pub mod`, `pub(crate) mod`) in a
/// `lib.rs`, `main.rs` or `mod.rs` declares `name.rs` or `name/mod.rs` beside
/// it. Their code is a test's, as a `#[cfg(test)] mod` block's is.
fn test_module_files(root: &Path, files: &[std::path::PathBuf]) -> BTreeSet<String> {
    use RustToken::{Ident, Punct};
    let mut out = BTreeSet::new();
    for f in files {
        let name = f.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !matches!(name, "lib.rs" | "main.rs" | "mod.rs") {
            continue;
        }
        let Ok(text) = fs::read_to_string(f) else {
            continue;
        };
        let r = rel(root, f);
        let dir = r.rsplit_once('/').map_or("", |(d, _)| d).to_string();
        let t = rust_tokens(&text);
        let is = |j: usize, want: &RustToken| t.get(j).is_some_and(|(k, _)| k == want);
        let mut i = 0;
        while i + 6 < t.len() {
            let cfg_test = is(i, &Punct('#'))
                && is(i + 1, &Punct('['))
                && is(i + 2, &Ident("cfg".into()))
                && is(i + 3, &Punct('('))
                && is(i + 4, &Ident("test".into()))
                && is(i + 5, &Punct(')'))
                && is(i + 6, &Punct(']'));
            if !cfg_test {
                i += 1;
                continue;
            }
            let mut j = i + 7;
            while is(j, &Punct('#')) && is(j + 1, &Punct('[')) {
                j = matching(&t, j + 1) + 1;
            }
            if is(j, &Ident("pub".into())) {
                j += 1;
                if is(j, &Punct('(')) {
                    j = matching(&t, j) + 1;
                }
            }
            if is(j, &Ident("mod".into())) && is(j + 2, &Punct(';')) {
                if let Some((Ident(m), _)) = t.get(j + 1) {
                    out.insert(format!("{dir}/{m}.rs"));
                    out.insert(format!("{dir}/{m}/mod.rs"));
                }
            }
            i = j.max(i + 1);
        }
    }
    out
}

// ─── Client values carry no identity ────────────────────────────────────────

/// The Bolt crate's files that are not the server side: the driver, which
/// decodes a server's results; the codec, which defines both mappings; and
/// the crate root, which re-exports them.
const BOLT_NOT_SERVER: &[&str] = &[
    "crates/engram-bolt/src/client.rs",
    "crates/engram-bolt/src/packstream.rs",
    "crates/engram-bolt/src/lib.rs",
];

/// Where the server decodes what a client sends.
const BOLT_SERVER: &str = "crates/engram-bolt/src/server.rs";

/// The library's crates. What a C caller passes as parameters or values, and
/// what a program hands the embedded facade, is client input as a Bolt
/// message is: the in-process path decodes it as the server does.
const LIBRARY_SRC: [&str; 2] = ["crates/engram-capi/src", "crates/engram/src"];

/// The library's files that decode no caller's input: the facade's wire
/// entry point, which reads the replies of the server it runs in-process.
const LIBRARY_NOT_CLIENT: &[&str] = &["crates/engram/src/wire.rs"];

/// Where the C ABI decodes the parameters and values a caller passes.
const CAPI_PARAMS: &str = "crates/engram-capi/src/safe/eve.rs";

/// The full graph mapping — `decode_value`, and `Decoder::new`, whose lists
/// and maps decode through it — never reads client input (remediation plan
/// gate G1). It turns a Node, Relationship or Path a client sent into an entity
/// with an id the client chose, which the engine never bound (the posture
/// review's H2). So on the server side of the Bolt crate — every file but
/// [`BOLT_NOT_SERVER`] — neither appears outside test code, which decodes the
/// server's own replies; the server reads with `Decoder::client_input` and
/// `decode_client_value`, and [`BOLT_SERVER`] must name the former, or the
/// rule is checking a file that no longer decodes. The library's crates
/// ([`LIBRARY_SRC`], but [`LIBRARY_NOT_CLIENT`]) are held to the same rule,
/// with every name any file of a crate binds to Bolt's (a `use`, a glob, an
/// `extern crate`, a re-export at its root) followed into its other files,
/// [`CAPI_PARAMS`] must name the client-input decoder as server.rs must, and
/// each of the library's crates must hold a file the rule scans. The scan
/// proves itself on fixtures first.
fn client_values_carry_no_identity(root: &Path, findings: &mut Vec<String>) -> String {
    const FIXTURE: &str = concat!(
        "fn serve(p: Pack, b: &[u8]) {\n",
        "    let v = crate::packstream::decode_value(p);\n",
        "    let d = Decoder::new(b);\n",
        "    let c = Decoder::client_input(b); // not Decoder::new(b)\n",
        "    let w = decode_client_value(p);\n",
        "    let s = \"decode_value\";\n",
        "    let t = MyDecoder::new(b).my_decode_value();\n",
        "}\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    fn the_reply() { let _ = decode_value(Decoder::new(b).decode()); }\n",
        "}\n",
    );
    let found = full_graph_decodes(FIXTURE);
    if found != [2, 3] {
        findings.push(format!(
            "the client-input rule found {found:?} in its fixture, where the full graph mapping is \
             used on lines 2 and 3: it would certify nothing"
        ));
    }
    // Outside Bolt, `decode_value` may be the crate's own name: the C ABI's
    // decodes a caller's value as the server does. Bolt's reaches a file under
    // other names too — renamed in a `use`, through an alias of its module or
    // crate, or from the crate root, which re-exports it.
    const LIBRARY_FIXTURE: &str = concat!(
        "use engram_bolt::packstream::{self, Decoder};\n",
        "fn params(p: Pack, b: &[u8]) {\n",
        "    let v = packstream::decode_value(p);\n",
        "    let d = Decoder::new(b);\n",
        "    let e = eve::decode_value(\"the value\", b);\n",
        "    let c = Decoder::client_input(b);\n",
        "}\n",
        "pub(crate) fn decode_value(what: &str, b: &[u8]) {}\n",
        "fn find(b: &[u8]) { let _ = decode_value(\"the value\", b); }\n",
        "use engram_bolt::packstream::{\n",
        "    self as wire, Decoder as Wire, decode_value as full,\n",
        "};\n",
        "fn renamed(p: Pack, b: &[u8]) {\n",
        "    let f = full(p);\n",
        "    let w = wire::decode_value(p);\n",
        "    let n = Wire::new(b);\n",
        "    let m = it.full(p);\n",
        "}\n",
    );
    const IMPORTED_FIXTURE: &str = concat!(
        "use engram_bolt::packstream::decode_value;\n",
        "fn run(p: Pack) { let _ = decode_value(p); }\n",
        "use engram_bolt::packstream as pack;\n",
        "use engram_bolt as bolt;\n",
        "fn more(p: Pack) {\n",
        "    let r = engram_bolt::decode_value(p);\n",
        "    let a = pack::decode_value(p);\n",
        "    let b = bolt::packstream::decode_value(p);\n",
        "    let e = eve::decode_value(\"the value\", p);\n",
        "}\n",
        "use self::pack::{decode_value as unpack};\n",
        "fn last(p: Pack) { let _ = unpack(p); }\n",
    );
    // A sibling of the C ABI's decoder, calling the crate's own by name.
    const OWN_IMPORT_FIXTURE: &str = concat!(
        "use crate::safe::eve::{decode_map, decode_value};\n",
        "fn find(b: &[u8]) { let _ = (decode_map(\"the map\", b), decode_value(\"the value\", b)); }\n",
    );
    let (found, imported, own) = (
        library_graph_decodes(LIBRARY_FIXTURE),
        library_graph_decodes(IMPORTED_FIXTURE),
        library_graph_decodes(OWN_IMPORT_FIXTURE),
    );
    if found != [3, 4, 11, 14, 15, 16] || imported != [1, 2, 6, 7, 8, 11, 12] || !own.is_empty() {
        findings.push(format!(
            "the client-input rule found {found:?}, {imported:?} and {own:?} in its library fixtures, where \
             Bolt's full graph mapping is used on lines 3, 4, 11, 14, 15 and 16, on 1, 2, 6, 7, 8, 11 and 12, \
             and on none: it would certify nothing"
        ));
    }
    // Across a crate's files (L-766): its root names Bolt's codec, mapping,
    // decoder and crate, and globs the codec, and another file reaches each
    // through `crate::`, `super::`, a `use` of the root's name or a glob of
    // the root; the crate's own module is not Bolt's, and a block comment
    // defines nothing.
    const ROOT_FIXTURE: &str = concat!(
        "pub use engram_bolt::packstream as wire;\n",
        "pub(crate) use engram_bolt::packstream::{decode_value as full, Decoder as Reader};\n",
        "extern crate engram_bolt as bolt_crate;\n",
        "pub use engram_bolt::packstream::*;\n",
    );
    const ACROSS_FIXTURE: &str = concat!(
        "use crate::full;\n",
        "use super::wire as w;\n",
        "fn run(p: Pack, b: &[u8]) {\n",
        "    let _ = crate::wire::decode_value(p);\n",
        "    let _ = full(p);\n",
        "    let _ = crate::Reader::new(b);\n",
        "    let _ = w::decode_value(p);\n",
        "    let _ = crate::bolt_crate::decode_value(p);\n",
        "    let _ = crate::own::decode_value(\"the value\", b);\n",
        "}\n",
        "/* fn decode_value */\n",
        "fn more(p: Pack) {\n",
        "    let _ = crate::decode_value(p);\n",
        "    let _ = decode_value(p);\n",
        "}\n",
    );
    const GLOB_FIXTURE: &str = concat!(
        "use crate::*;\n",
        "fn run(p: Pack, b: &[u8]) {\n",
        "    let _ = wire::decode_value(p);\n",
        "    let _ = Reader::new(b);\n",
        "    let _ = full(p);\n",
        "}\n",
    );
    let shared = crate_bolt_names(&[ROOT_FIXTURE, ACROSS_FIXTURE, GLOB_FIXTURE]);
    let (root_found, across, globbed) = (
        library_graph_decodes_in(ROOT_FIXTURE, &shared),
        library_graph_decodes_in(ACROSS_FIXTURE, &shared),
        library_graph_decodes_in(GLOB_FIXTURE, &shared),
    );
    if root_found != [2] || across != [1, 4, 5, 6, 7, 8, 13, 14] || globbed != [3, 4, 5] {
        findings.push(format!(
            "the client-input rule found {root_found:?}, {across:?} and {globbed:?} in its three-file crate \
             fixture, where Bolt's full graph mapping is used on line 2 of the root, on lines 1, 4, 5, 6, 7, 8, \
             13 and 14 of the second file and on lines 3, 4 and 5 of the third: a name one file of a crate \
             binds would get past it in another"
        ));
    }
    let mut files = Vec::new();
    crate::rust_files(&root.join("crates").join("engram-bolt").join("src"), &mut files);
    let (mut scanned, mut client_decoders, mut sites) = (0usize, 0usize, Vec::new());
    for f in &files {
        let rel = rel(root, f);
        if BOLT_NOT_SERVER.contains(&rel.as_str()) {
            continue;
        }
        let Ok(text) = fs::read_to_string(f) else {
            continue;
        };
        scanned += 1;
        sites.extend(full_graph_decodes(&text).into_iter().map(|n| format!("{rel}:{n}")));
        if rel == BOLT_SERVER {
            client_decoders = non_test_lines(&text)
                .into_iter()
                .filter(|(_, l)| blank_literals(l).contains("Decoder::client_input("))
                .count();
        }
    }
    if !sites.is_empty() {
        findings.push(format!(
            "the server side of Bolt decodes with the full graph mapping at {sites:?}: a node, \
             relationship or path a client sent would become an entity with an id the client \
             chose. Decode client input with `Decoder::client_input` and `decode_client_value`."
        ));
    }
    if client_decoders == 0 {
        findings.push(format!(
            "{BOLT_SERVER} never constructs `Decoder::client_input`: the rule is checking a file \
             that no longer decodes what a client sends"
        ));
    }

    let (mut library_scanned, mut capi_decoders, mut library_sites) = (0usize, 0usize, Vec::new());
    for dir in LIBRARY_SRC {
        let mut library = Vec::new();
        crate::rust_files(&root.join(dir), &mut library);
        let texts: Vec<(String, String)> = library
            .iter()
            .filter_map(|f| fs::read_to_string(f).ok().map(|t| (rel(root, f), t)))
            .collect();
        // What any file of the crate binds to Bolt's, the exempt file's
        // included: a name its root re-exports reaches every other file.
        let shared = crate_bolt_names(&texts.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>());
        let mut in_dir = 0usize;
        for (rel, text) in &texts {
            if LIBRARY_NOT_CLIENT.contains(&rel.as_str()) {
                continue;
            }
            in_dir += 1;
            library_sites.extend(library_graph_decodes_in(text, &shared).into_iter().map(|n| format!("{rel}:{n}")));
            if *rel == CAPI_PARAMS {
                capi_decoders = non_test_lines(text)
                    .into_iter()
                    .filter(|(_, l)| blank_literals(l).contains("Decoder::client_input("))
                    .count();
            }
        }
        // A crate moved or emptied would leave its callers' input unchecked
        // while the gate still passed.
        if in_dir == 0 {
            findings.push(format!(
                "{dir} holds no source file the client-input rule scans: the rule is checking nothing \
                 of it, so what its caller passes would go unchecked"
            ));
        }
        library_scanned += in_dir;
    }
    if !library_sites.is_empty() {
        findings.push(format!(
            "the library decodes what its caller passes with Bolt's full graph mapping at \
             {library_sites:?}: a node, relationship or path a C caller or a program built would \
             become an entity with an id it chose. Decode it with `Decoder::client_input` and \
             `decode_client_value`, as the server does."
        ));
    }
    if capi_decoders == 0 {
        findings.push(format!(
            "{CAPI_PARAMS} never constructs `Decoder::client_input`: the rule is checking a file \
             that no longer decodes what a C caller passes"
        ));
    }
    format!(
        "client input: {client_decoders} client-input decoder(s) in server.rs and {capi_decoders} in \
         the C ABI's, {} full-graph decode(s) across {scanned} server-side and {library_scanned} \
         library file(s) (fixtures found)",
        sites.len() + library_sites.len()
    )
}

/// The line of every use of the full graph mapping — the identifier
/// `decode_value`, or `Decoder::new` — in `text`'s non-test code, literals and
/// comments excluded, and a longer identifier (`decode_client_value`,
/// `MyDecoder::new`) not mistaken for one.
fn full_graph_decodes(text: &str) -> Vec<usize> {
    graph_decodes(text, false)
}

/// [`full_graph_decodes`] in a crate outside Bolt, where `decode_value` may be
/// a name of the crate's own, so the file's `use` items decide whose it is.
/// Bolt's is every `use` of it from Bolt's crate or its `packstream` module,
/// under any name and in any file; a path through either, or through a name
/// a `use` or an `extern crate` binds to one (`wire::decode_value` after `use
/// engram_bolt::packstream as wire`); a name a `use` binds to Bolt's
/// (`full(p)` after `decode_value as full`); and the bare name in a file that
/// neither defines a `decode_value` of its own nor imports one by name from
/// elsewhere. Another path's (`eve::decode_value`) and a method's are not
/// Bolt's. `Decoder::new` is Bolt's wherever it is written, under any name a
/// `use` gives `Decoder`. A name another file of the crate binds is not seen
/// here: [`library_graph_decodes_in`] takes them.
fn library_graph_decodes(text: &str) -> Vec<usize> {
    library_graph_decodes_in(text, &BoltNames::default())
}

/// [`library_graph_decodes`] in a crate whose files bind `shared` to Bolt's
/// crate, codec, mapping and decoder ([`crate_bolt_names`]): a path through
/// `crate`, `super` or `self` reaches what another of its files bound
/// (`crate::wire::decode_value` after `pub use engram_bolt::packstream as
/// wire` at the crate's root), as a `use` of one does (ledger L-766).
fn library_graph_decodes_in(text: &str, shared: &BoltNames) -> Vec<usize> {
    scan_bolt(text, true, shared).0
}

/// What Bolt's crate, its codec module, its full mapping and its decoder go
/// by: in one file, or across a crate's files.
#[derive(Clone, Debug, PartialEq, Eq)]
struct BoltNames {
    crates: BTreeSet<String>,
    modules: BTreeSet<String>,
    /// Names bound to Bolt's `decode_value`, that name itself included.
    values: BTreeSet<String>,
    /// Names bound to Bolt's `Decoder`.
    decoders: BTreeSet<String>,
}

impl Default for BoltNames {
    fn default() -> BoltNames {
        BoltNames {
            crates: BTreeSet::from(["engram_bolt".to_string()]),
            modules: BTreeSet::from(["packstream".to_string()]),
            values: BTreeSet::new(),
            decoders: BTreeSet::from(["Decoder".to_string()]),
        }
    }
}

impl BoltNames {
    fn crate_or_module(&self, s: &str) -> bool {
        self.crates.contains(s) || self.modules.contains(s)
    }

    fn extend(&mut self, other: &BoltNames) {
        self.crates.extend(other.crates.iter().cloned());
        self.modules.extend(other.modules.iter().cloned());
        self.values.extend(other.values.iter().cloned());
        self.decoders.extend(other.decoders.iter().cloned());
    }
}

/// The path past its leading `crate`, `super` and `self`, when it begins at
/// this crate, where another of its files may have bound what it names.
fn crate_relative<'p>(path: &'p [&'p str]) -> Option<&'p [&'p str]> {
    let skip = path
        .iter()
        .take_while(|s| matches!(**s, "crate" | "super" | "self"))
        .count();
    (skip > 0).then(|| &path[skip..])
}

/// The names every file of a crate binds to Bolt's, the crate's `texts`
/// together: each file's `use` and `extern crate` items, a glob of Bolt's
/// crate or codec and a glob of the crate's root (`use crate::*`) among them,
/// until a name bound through another (`use crate::wire as w`) adds none.
fn crate_bolt_names(texts: &[&str]) -> BoltNames {
    let mut shared = BoltNames::default();
    loop {
        let mut next = shared.clone();
        for text in texts {
            next.extend(&scan_bolt(text, true, &shared).1);
        }
        if next == shared {
            return shared;
        }
        shared = next;
    }
}

/// One name a `use` item binds: the path it imports, with `self` resolved to
/// its module; the name it binds there (`None` for a glob); and the line of
/// the path's last segment.
struct UseLeaf {
    path: Vec<String>,
    name: Option<String>,
    line: usize,
}

fn graph_decodes(text: &str, outside_bolt: bool) -> Vec<usize> {
    scan_bolt(text, outside_bolt, &BoltNames::default()).0
}

/// The lines of `text` that use Bolt's full graph mapping, and the names the
/// file binds to Bolt's; `shared` is what the crate's other files bind.
fn scan_bolt(text: &str, outside_bolt: bool, shared: &BoltNames) -> (Vec<usize>, BoltNames) {
    let lexed = code_tokens(text);
    let toks: Vec<(usize, &str)> = lexed.iter().map(|(n, t)| (*n, t.as_str())).collect();
    let (leaves, in_use) = use_leaves(&toks);
    let at = |k: usize| toks.get(k).map_or("", |t| t.1);
    // The names this file gives Bolt's crate and codec module.
    let mut names = BoltNames::default();
    // `extern crate engram_bolt as b;` binds a name for the crate as a `use`
    // does.
    for k in 0..toks.len() {
        if at(k) == "extern" && at(k + 1) == "crate" && at(k + 3) == "as" && names.crates.contains(at(k + 2)) {
            names.crates.insert(at(k + 4).to_string());
        }
    }
    // `use crate::*;` or `use super::*;` brings in every name the crate's
    // other files gave Bolt's crate, codec, mapping and decoder. A `super`
    // is taken for the crate's root, so a name of a module between them is
    // taken too, which can only refuse more.
    let globs_the_root = leaves.iter().any(|l| {
        l.name.is_none()
            && crate_relative(&l.path.iter().map(String::as_str).collect::<Vec<_>>()).is_some_and(<[&str]>::is_empty)
    });
    if globs_the_root {
        names.extend(shared);
    }
    loop {
        let before = names.crates.len() + names.modules.len();
        for leaf in &leaves {
            let (Some(name), [first, rest @ ..]) = (&leaf.name, leaf.path.as_slice()) else {
                continue;
            };
            let path: Vec<&str> = leaf.path.iter().map(String::as_str).collect();
            if rest.is_empty() && names.crates.contains(first) {
                names.crates.insert(name.clone());
            } else if (rest.is_empty() && names.modules.contains(first))
                || (names.crates.contains(first) && rest == ["packstream"])
            {
                names.modules.insert(name.clone());
            } else if let Some(rel) = crate_relative(&path) {
                // `use crate::wire as w;` after another file bound `wire`.
                match rel {
                    [one] if shared.crates.contains(*one) => {
                        names.crates.insert(name.clone());
                    }
                    [one] if shared.modules.contains(*one) => {
                        names.modules.insert(name.clone());
                    }
                    [one, "packstream"] if shared.crates.contains(*one) => {
                        names.modules.insert(name.clone());
                    }
                    _ => {}
                }
            }
        }
        if names.crates.len() + names.modules.len() == before {
            break;
        }
    }
    // Whether what `qualifier::item` names is Bolt's: the qualifier starts at
    // Bolt's crate or codec module, or ends in one, under any name this file
    // gives them, or begins at this crate and goes through a name another of
    // its files gave one. On Bolt's server side, everything is.
    let bound = names.clone();
    let through_bolt = |qualifier: &[&str]| {
        !outside_bolt
            || qualifier.iter().find(|s| **s != "self").is_some_and(|s| bound.crate_or_module(s))
            || qualifier.last().is_some_and(|s| bound.crate_or_module(s))
            || crate_relative(qualifier).is_some_and(|rel| {
                rel.first().is_some_and(|s| shared.crate_or_module(s))
                    || rel.last().is_some_and(|s| shared.crate_or_module(s))
            })
    };
    // Whether a glob's path is Bolt's crate or codec module, under any name
    // this file or another of the crate's gave it: its glob brings in the
    // full mapping and the decoder by their own names.
    let globs_bolt = |path: &[&str]| match crate_relative(path) {
        Some([one]) => shared.crate_or_module(one) || bound.crate_or_module(one),
        Some([one, "packstream"]) => shared.crates.contains(*one) || bound.crates.contains(*one),
        Some(_) => false,
        None => match path {
            [one] => bound.crate_or_module(one),
            [one, "packstream"] => bound.crates.contains(*one),
            _ => false,
        },
    };
    let mut out = BTreeSet::new();
    let mut imports_its_own = false;
    let mut values = BTreeSet::new();
    let mut decoders = BTreeSet::new();
    for leaf in &leaves {
        if leaf.name.is_none() {
            // `pub use engram_bolt::packstream::*;` at a crate's root makes
            // `crate::decode_value` Bolt's in its every other file.
            if globs_bolt(&leaf.path.iter().map(String::as_str).collect::<Vec<_>>()) {
                values.insert("decode_value".to_string());
                decoders.insert("Decoder".to_string());
            }
            continue;
        }
        let (Some((last, qualifier)), Some(name)) = (leaf.path.split_last(), leaf.name.as_deref()) else {
            continue;
        };
        let qualifier: Vec<&str> = qualifier.iter().map(String::as_str).collect();
        let from_this_crate = crate_relative(&qualifier).is_some();
        match (last.as_str(), through_bolt(&qualifier)) {
            ("decode_value", true) => {
                out.insert(leaf.line);
                values.insert(name.to_string());
            }
            ("Decoder", true) => {
                decoders.insert(name.to_string());
            }
            // `use crate::full;` after another file bound `full` to Bolt's.
            (item, _) if from_this_crate && shared.values.contains(item) => {
                out.insert(leaf.line);
                values.insert(name.to_string());
            }
            (item, _) if from_this_crate && shared.decoders.contains(item) => {
                decoders.insert(name.to_string());
            }
            ("decode_value", false) => imports_its_own |= name == "decode_value",
            _ => {}
        }
    }
    names.values.extend(values);
    names.decoders.extend(decoders);
    let mut renamed = names.values.clone();
    renamed.remove("decode_value");
    let defines_its_own =
        outside_bolt && (1..toks.len()).any(|k| !in_use[k] && toks[k].1 == "decode_value" && toks[k - 1].1 == "fn");
    // The path before the token at `k`, segment by segment.
    let path_before = |k: usize| {
        let mut path = Vec::new();
        let mut j = k - 1;
        while j >= 1 && at(j) == "::" && is_ident(at(j - 1)) {
            path.insert(0, at(j - 1));
            if j < 2 {
                break;
            }
            j -= 2;
        }
        path
    };
    // `crate::item`, where another of the crate's files bound `item` in `set`:
    // at the crate's root, not in a module of it (`crate::own::decode_value`
    // is the crate's own, though its root globs Bolt's codec).
    let shared_item = |k: usize, set: &BTreeSet<String>| {
        k > 0
            && at(k - 1) == "::"
            && set.contains(at(k))
            && crate_relative(&path_before(k)).is_some_and(<[&str]>::is_empty)
    };
    for (k, &(line, tok)) in toks.iter().enumerate() {
        if in_use[k] {
            continue;
        }
        let prev = if k == 0 { "" } else { toks[k - 1].1 };
        let bolts = if tok == "decode_value" {
            match prev {
                _ if !outside_bolt => true,
                "." | "fn" => false,
                "::" => through_bolt(&path_before(k)) || shared_item(k, &shared.values),
                _ => !defines_its_own && !imports_its_own,
            }
        } else if (renamed.contains(tok) && !matches!(prev, "." | "::" | "fn")) || shared_item(k, &shared.values) {
            true
        } else {
            (names.decoders.contains(tok) || shared_item(k, &shared.decoders))
                && at(k + 1) == "::"
                && at(k + 2) == "new"
        };
        if bolts {
            out.insert(line);
        }
    }
    (out.into_iter().collect(), names)
}

/// Whether `t` is an identifier (or a number) rather than punctuation.
fn is_ident(t: &str) -> bool {
    t.bytes().next().is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_')
}

/// The code tokens of `text` outside `#[cfg(test)]` items, each with its
/// line: identifiers, `::`, every other punctuation character on its own,
/// and each string literal as one token `""`. The file is lexed as Rust
/// lexes it ([`rust_tokens`]), so a block comment, and a string's text over
/// several lines, is no code: `/* fn decode_value */`, or a continuation
/// line reading `fn decode_value`, hides no call (ledger L-766).
pub(crate) fn code_tokens(text: &str) -> Vec<(usize, String)> {
    let lexed = without_test_items(rust_tokens(text));
    let mut out = Vec::with_capacity(lexed.len());
    let mut i = 0;
    while i < lexed.len() {
        let (tok, line) = &lexed[i];
        match tok {
            RustToken::Ident(w) => out.push((*line, w.clone())),
            RustToken::Str(_) => out.push((*line, "\"\"".to_string())),
            RustToken::Punct(':') if matches!(lexed.get(i + 1), Some((RustToken::Punct(':'), _))) => {
                out.push((*line, "::".to_string()));
                i += 1;
            }
            RustToken::Punct(c) => out.push((*line, c.to_string())),
        }
        i += 1;
    }
    out
}

/// Every name the `use` items among `toks` bind, and which tokens are part
/// of a `use` item (from `use` to its `;`).
fn use_leaves(toks: &[(usize, &str)]) -> (Vec<UseLeaf>, Vec<bool>) {
    fn tree(toks: &[(usize, &str)], j: &mut usize, mut path: Vec<String>, out: &mut Vec<UseLeaf>) {
        loop {
            let Some(&(line, t)) = toks.get(*j) else {
                return;
            };
            match t {
                "::" => *j += 1,
                "{" => {
                    *j += 1;
                    loop {
                        match toks.get(*j).map(|t| t.1) {
                            Some("}") => {
                                *j += 1;
                                return;
                            }
                            None | Some(";") => return,
                            Some(",") => *j += 1,
                            Some(_) => {
                                let from = *j;
                                tree(toks, j, path.clone(), out);
                                if *j == from {
                                    *j += 1;
                                }
                            }
                        }
                    }
                }
                "*" => {
                    *j += 1;
                    out.push(UseLeaf { path, name: None, line });
                    return;
                }
                _ if is_ident(t) => {
                    *j += 1;
                    path.push(t.to_string());
                    if toks.get(*j).map(|t| t.1) == Some("::") {
                        continue;
                    }
                    if path.last().is_some_and(|s| s == "self") {
                        path.pop();
                    }
                    let mut name = path.last().cloned();
                    if toks.get(*j).map(|t| t.1) == Some("as") {
                        name = toks.get(*j + 1).map(|t| t.1.to_string());
                        *j += 2;
                    }
                    out.push(UseLeaf { path, name, line });
                    return;
                }
                _ => return,
            }
        }
    }
    let (mut leaves, mut in_use) = (Vec::new(), vec![false; toks.len()]);
    let mut k = 0;
    while k < toks.len() {
        let starts = toks[k].1 == "use"
            && (k == 0 || !matches!(toks[k - 1].1, "." | "::"))
            && toks.get(k + 1).is_some_and(|t| t.1 == "::" || t.1 == "{" || is_ident(t.1));
        if !starts {
            k += 1;
            continue;
        }
        let mut j = k + 1;
        tree(toks, &mut j, Vec::new(), &mut leaves);
        while j < toks.len() && toks[j].1 != ";" {
            j += 1;
        }
        let end = j.min(toks.len() - 1);
        in_use[k..=end].iter_mut().for_each(|u| *u = true);
        k = end + 1;
    }
    (leaves, in_use)
}

// ─── A string literal keeps its line continuations ──────────────────────────

/// The shortest run of spaces, mid-line in a one-line string, that this rule
/// reads as a line continuation lost from a literal written over several
/// lines: a continuation line's indentation, kept when its `\` went.
const LOST_CONTINUATION_RUN: usize = 8;

/// The longest label, in bytes, that a run of spaces after it aligns to its
/// value: `"compared:"` and `"hnsw alone:"` before their columns. A literal
/// whose first source line lost its continuation holds more of a sentence
/// than this before the run.
const ALIGNED_LABEL_MAX: usize = 24;

/// No string literal holds a line continuation that was lost (ledger L-1417,
/// L-1600). A message written over several source lines ends each with `\`,
/// which joins the next line at its first character; a conversion or a merge
/// that drops the `\` and the line break leaves the next line's indentation
/// in the text, a run of spaces in the middle of a sentence an operator, or
/// whoever's test run failed, reads (`"...its key custodian did not answer;
/// its statements are refused"`), or of a statement the engine is sent.
///
/// The rule reads every non-raw string literal of every `.rs` file under
/// `crates/` (each crate's `src`, test modules included, its `tests`, its
/// examples and its benches), xtask's `src` and `fuzz/`: one whose text is one
/// line, begins with something other than whitespace and formats no value to
/// a width (`{x:8.2}`, `{:<22}`) may hold no run of [`LOST_CONTINUATION_RUN`]
/// spaces or more between two characters, unless the run aligns a label to
/// its value: the text before it, from the literal's start, is a label of at
/// most [`ALIGNED_LABEL_MAX`] bytes ending in `:`. A single word before the
/// run is no label: `"MATCH"`, a run, then `"(n) RETURN n"` lost its
/// continuation after its first word (ledger L-1724). A run
/// before a placeholder after a sentence is refused like any other: `"...the
/// live OpenBao:<run>{unwrapped:?}"` lost its continuation as surely as a
/// run before a word. Text over several lines, a table's row (indented, or
/// formatted to widths) and a label aligned to its value lay columns out on
/// purpose. The rule proves itself on a fixture first.
fn strings_keep_their_line_continuations(root: &Path, findings: &mut Vec<String>) -> String {
    let fixture = lost_continuation_fixture();
    let found: Vec<usize> = lost_continuations(&fixture).into_iter().map(|(n, _)| n).collect();
    if found != LOST_CONTINUATION_FIXTURE_LINES {
        findings.push(format!(
            "the line-continuation rule found {found:?} in its fixture, where a continuation was lost on \
             lines {LOST_CONTINUATION_FIXTURE_LINES:?} and nowhere else: it would certify nothing"
        ));
    }
    let mut files = Vec::new();
    crate::rust_files(&root.join("crates"), &mut files);
    crate::rust_files(&root.join("xtask").join("src"), &mut files);
    crate::rust_files(&root.join("fuzz"), &mut files);
    let (mut scanned, mut sites) = (0usize, Vec::new());
    for f in &files {
        let rel = rel(root, f);
        let Ok(text) = fs::read_to_string(f) else {
            continue;
        };
        scanned += 1;
        sites.extend(lost_continuations(&text).into_iter().map(|(n, run)| format!("{rel}:{n} ({run} spaces)")));
    }
    if !sites.is_empty() {
        findings.push(format!(
            "a string literal holds a run of spaces where a line continuation was lost, at {sites:?}: the next \
             line's indentation is in the text. End the line before the run with `\\`, so the literal \
             continues at the next line's first character, or write the text on one line"
        ));
    }
    if scanned < 100 {
        findings.push(format!(
            "the line-continuation rule read {scanned} source file(s), too few to be the workspace's: the walk \
             is broken"
        ));
    }
    format!(
        "line continuations: {scanned} source file(s), {} lost (fixture found)",
        sites.len()
    )
}

/// The lines of [`lost_continuation_fixture`] that lost a continuation.
const LOST_CONTINUATION_FIXTURE_LINES: [usize; 6] = [3, 4, 5, 14, 15, 19];

/// The rule's own proof, built here so that no literal of this file holds
/// the run it is about: lines 3 (a message), 4 (a statement), 5 (a byte
/// string), 14 (a message whose run comes before a placeholder, after a
/// sentence), 15 (a statement whose run follows its first word, ledger
/// L-1724) and 19 (a test's statement) lost a continuation; the others lay
/// text out on purpose (line 9 a label aligned to its value), keep theirs,
/// are raw or are comments.
fn lost_continuation_fixture() -> String {
    let run = " ".repeat(LOST_CONTINUATION_RUN + 2);
    [
        "fn report(realm: u32, n: u64) {".to_string(),
        "    let _ = 'a'; let _ = '\"'; let _ = '\\'';".to_string(),
        format!("    log(format!(\"realm {{realm}} did not answer;{run}its statements are refused\"));"),
        format!("    run(\"MATCH (n:N){run}RETURN n\");"),
        format!("    let _ = b\"ab cd{run}ef\";"),
        format!("    eprintln!(\"usage:\\n  --in FILE{run}the file to load\\n\");"),
        format!("    println!(\"  vertices{run}w1\");"),
        format!("    println!(\"{{alg:<22}}{run}{{ms:8.2}} ms\");"),
        format!("    println!(\"compared:{run}{{n}}\");"),
        format!("    let _ = r\"raw{run}text\";"),
        format!("    // a comment{run}with a run"),
        "    log(\"a message \\".to_string(),
        "         continued on its next line\");".to_string(),
        format!("    assert!(n > 0, \"the backup unwrapped the key through the live OpenBao:{run}{{n}}\");"),
        format!("    run(\"MATCH{run}(n) RETURN n\");"),
        "}".to_string(),
        "#[cfg(test)]".to_string(),
        "mod tests {".to_string(),
        format!("    fn t() {{ run(\"MATCH (n){run}RETURN n\"); }}"),
        "}".to_string(),
    ]
    .join("\n")
}

/// `(line, run)` for each non-raw string literal in `text` that holds a lost
/// line continuation, by the line it opens on.
fn lost_continuations(text: &str) -> Vec<(usize, usize)> {
    let b = text.as_bytes();
    let ident = |k: usize| b[k].is_ascii_alphanumeric() || b[k] == b'_';
    let mut out = Vec::new();
    let (mut i, mut line) = (0usize, 1usize);
    // Moves `i` to `end`, counting the line breaks it passes.
    let advance = |i: &mut usize, line: &mut usize, end: usize| {
        *line += b[*i..end].iter().filter(|c| **c == b'\n').count();
        *i = end;
    };
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                let end = text[i..].find('\n').map_or(b.len(), |n| i + n);
                advance(&mut i, &mut line, end);
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let end = text[i + 2..].find("*/").map_or(b.len(), |n| i + 2 + n + 2);
                advance(&mut i, &mut line, end);
            }
            b'r' | b'b' if i == 0 || !ident(i - 1) => {
                // A raw string's text is as written, line breaks and all.
                let r = usize::from(b[i] == b'b');
                let hashes = b.get(i + r + 1..).map_or(0, |t| t.iter().take_while(|c| **c == b'#').count());
                if b.get(i + r) == Some(&b'r') && b.get(i + r + 1 + hashes) == Some(&b'"') {
                    let open = i + r + 2 + hashes;
                    let close = format!("\"{}", "#".repeat(hashes));
                    let end = text[open..].find(&close).map_or(b.len(), |n| open + n + close.len());
                    advance(&mut i, &mut line, end);
                } else {
                    i += 1;
                }
            }
            b'\'' => {
                // A character literal, or else a lifetime or a label.
                let len = if b.get(i + 1) == Some(&b'\\') {
                    text.get(i + 3..).and_then(|r| r.find('\'')).filter(|n| *n < 10).map(|n| n + 4)
                } else {
                    text[i + 1..]
                        .chars()
                        .next()
                        .map(char::len_utf8)
                        .filter(|n| b.get(i + 1 + n) == Some(&b'\''))
                        .map(|n| n + 2)
                };
                i += len.unwrap_or(1);
            }
            b'"' => {
                let opens = line;
                let mut value = String::new();
                let mut j = i + 1;
                while j < b.len() && b[j] != b'"' {
                    match b[j] {
                        b'\\' if matches!(b.get(j + 1), Some(b'\n' | b'\r')) => {
                            // A continuation: the line break and the next
                            // line's leading whitespace are not text.
                            j += 1;
                            while j < b.len() && b[j].is_ascii_whitespace() {
                                line += usize::from(b[j] == b'\n');
                                j += 1;
                            }
                        }
                        b'\\' => {
                            value.push(if b.get(j + 1) == Some(&b'n') { '\n' } else { 'x' });
                            j += 2;
                        }
                        c => {
                            line += usize::from(c == b'\n');
                            value.push(if c.is_ascii() { c as char } else { 'x' });
                            j += 1;
                        }
                    }
                }
                if let Some(run) = lost_continuation(&value) {
                    out.push((opens, run));
                }
                i = (j + 1).min(b.len());
            }
            b'\n' => {
                line += 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    out
}

/// The run of spaces in a literal's `text` that a lost continuation left, if
/// any ([`strings_keep_their_line_continuations`] says which text lays
/// columns out instead).
fn lost_continuation(text: &str) -> Option<usize> {
    if text.contains(['\n', '\r']) || text.starts_with(char::is_whitespace) || formats_to_a_width(text) {
        return None;
    }
    let b = text.as_bytes();
    let mut k = 0;
    while k < b.len() {
        if b[k] != b' ' {
            k += 1;
            continue;
        }
        let end = k + b[k..].iter().take_while(|c| **c == b' ').count();
        if end - k >= LOST_CONTINUATION_RUN && k > 0 && end < b.len() && !aligns_a_label(&text[..k]) {
            return Some(end - k);
        }
        k = end;
    }
    None
}

/// Whether `before`, a literal's text up to a run of spaces, is a label the
/// run aligns to its value: at most [`ALIGNED_LABEL_MAX`] bytes, ending in
/// `:` (`"compared:"`). A single word before the run is no label: `"MATCH"`
/// and a run, then `"(n) RETURN n"`, is a statement whose first line lost
/// its continuation (ledger L-1724), and a column after a word is written as
/// a width (`{:<9}`).
fn aligns_a_label(before: &str) -> bool {
    before.len() <= ALIGNED_LABEL_MAX && before.ends_with(':')
}

/// Whether `text`, as a format string, gives a placeholder a width: a spec
/// after its `:` that, past a fill and alignment, a sign and `#`, begins
/// with a digit or names its width (`width$`).
fn formats_to_a_width(text: &str) -> bool {
    text.split('{').skip(1).filter(|p| !p.is_empty()).any(|p| {
        let inner = p.split('}').next().unwrap_or("");
        let Some((_, spec)) = inner.split_once(':') else {
            return false;
        };
        let mut s = spec;
        let chars: Vec<char> = s.chars().take(2).collect();
        if chars.len() == 2 && matches!(chars[1], '<' | '^' | '>') {
            s = &s[chars[0].len_utf8() + 1..];
        } else if s.starts_with(['<', '^', '>']) {
            s = &s[1..];
        }
        let s = s.trim_start_matches(['+', '-', '#']);
        s.starts_with(|c: char| c.is_ascii_digit()) || s.split('.').next().is_some_and(|w| w.ends_with('$'))
    })
}

// ─── Text is not UTF-8 read as Windows-1252 ─────────────────────────────────

/// Where [`text_is_not_mis_decoded`] reads, from the repository root: every
/// crate, the gates, the fuzz targets and the book's sources, whole, beside
/// the root's own Markdown.
const DECODED_TEXT_DIRS: &[&str] = &["crates", "xtask", "fuzz", "docs/book/src"];

/// The extensions of the files it reads there: the sources, their manifests,
/// the C ABI's header and programs, the openCypher TCK's scenarios, the live
/// tests' JavaScript, and the text and data kept beside them.
const DECODED_TEXT_EXTENSIONS: &[&str] =
    &["rs", "md", "toml", "h", "c", "py", "txt", "json", "sh", "yml", "yaml", "feature", "mjs"];

/// What Windows-1252 shows for `byte`: the byte itself as a character, but
/// for 0x80 to 0x9F, which it gives to punctuation, `€` and a few letters.
/// The five of those it leaves undefined are shown as the control character
/// of the same number, as Windows' own conversion shows them.
fn windows_1252(byte: u8) -> char {
    const HIGH: [char; 32] = [
        '\u{20ac}', '\u{81}', '\u{201a}', '\u{192}', '\u{201e}', '\u{2026}', '\u{2020}', '\u{2021}', '\u{2c6}',
        '\u{2030}', '\u{160}', '\u{2039}', '\u{152}', '\u{8d}', '\u{17d}', '\u{8f}', '\u{90}', '\u{2018}', '\u{2019}',
        '\u{201c}', '\u{201d}', '\u{2022}', '\u{2013}', '\u{2014}', '\u{2dc}', '\u{2122}', '\u{161}', '\u{203a}',
        '\u{153}', '\u{9d}', '\u{17e}', '\u{178}',
    ];
    match byte {
        0x80..=0x9f => HIGH[usize::from(byte - 0x80)],
        _ => char::from(byte),
    }
}

/// No text file of the tree holds UTF-8 that was read as Windows-1252 and
/// written back (ledger L-1545). A script that reads a file in the system's
/// code page and writes it out as UTF-8 turns each character of two or three
/// bytes into two or three characters: an em dash, `E2 80 94`, becomes
/// U+00E2, U+20AC and U+201D, and every rendering of the doc comment, message
/// or page shows the three. The rule reads every file of
/// [`DECODED_TEXT_EXTENSIONS`] under [`DECODED_TEXT_DIRS`], and the root's
/// Markdown, for the lead bytes of the Latin-1 letters and signs (`C2`, `C3`)
/// and of punctuation, arrows, mathematics and box drawing (`E2`) read so,
/// each followed by what Windows-1252 shows for a continuation byte (0x80 to
/// 0xBF): a pair no word of the tree's text holds. It proves itself on a
/// fixture first.
fn text_is_not_mis_decoded(root: &Path, findings: &mut Vec<String>) -> String {
    let fixture = mis_decoded_fixture();
    let found = mis_decoded_lines(&fixture);
    if found != [2, 3, 4, 5, 6] {
        findings.push(format!(
            "the mis-decoded-text rule found {found:?} in its fixture, where lines 2 to 6 were read as Windows-1252 \
             and nothing else was: it would certify nothing"
        ));
    }
    let (scanned, sites) = mis_decoded_sites(root);
    if !sites.is_empty() {
        findings.push(format!(
            "text was read as Windows-1252 and written back as UTF-8, at {sites:?}: each of its characters of two or \
             three bytes shows as two or three. Write each character back as it was (an em dash, a quote, an arrow, a \
             box-drawing line), and edit with a tool that reads and writes UTF-8 (in Python, \
             open(path, encoding='utf-8', newline=''))"
        ));
    }
    if scanned < 300 {
        findings.push(format!(
            "the mis-decoded-text rule read {scanned} file(s), too few to be the tree's: the walk is broken"
        ));
    }
    format!("mis-decoded text: {scanned} file(s), {} mis-decoded (fixture found)", sites.len())
}

/// How many files [`text_is_not_mis_decoded`] read under `root`, and
/// `path:line` for each line of them that holds mis-decoded text. A file
/// that is not UTF-8 is not this rule's to read.
fn mis_decoded_sites(root: &Path) -> (usize, Vec<String>) {
    fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if name != "target" && name != ".git" {
                    walk(&p, out);
                }
            } else if p
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|x| DECODED_TEXT_EXTENSIONS.contains(&x))
            {
                out.push(p);
            }
        }
    }
    let mut files = Vec::new();
    for dir in DECODED_TEXT_DIRS {
        walk(&root.join(dir), &mut files);
    }
    if let Ok(entries) = fs::read_dir(root) {
        files.extend(
            entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("md")),
        );
    }
    let (mut scanned, mut sites) = (0usize, Vec::new());
    for f in &files {
        let Some(text) = fs::read(f).ok().and_then(|b| String::from_utf8(b).ok()) else {
            continue;
        };
        scanned += 1;
        let rel = rel(root, f);
        sites.extend(mis_decoded_lines(&text).into_iter().map(|n| format!("{rel}:{n}")));
    }
    sites.sort();
    (scanned, sites)
}

/// The lines of `text`, from 1, that hold a lead byte read as Windows-1252
/// (`C2`, `C3` or `E2`, shown as itself) followed by a continuation byte
/// read so.
fn mis_decoded_lines(text: &str) -> Vec<usize> {
    let continuation = |c: char| (0x80u8..=0xbf).any(|b| windows_1252(b) == c);
    text.lines()
        .enumerate()
        .filter(|(_, line)| {
            let chars: Vec<char> = line.chars().collect();
            chars
                .windows(2)
                .any(|w| matches!(w[0], '\u{c2}' | '\u{c3}' | '\u{e2}') && continuation(w[1]))
        })
        .map(|(n, _)| n + 1)
        .collect()
}

/// The rule's own proof, built here so that no text of this file holds what
/// the rule refuses: lines 2 to 6 hold a character read as Windows-1252 (an
/// em dash, an arrow, a box-drawing line, an `é` beside a real one, a `§`);
/// the rest hold the same characters as they are, and the three lead
/// characters beside letters, as French or a name may.
fn mis_decoded_fixture() -> String {
    let misread = |s: &str| -> String { s.bytes().map(windows_1252).collect() };
    [
        "// text read as Windows-1252, and text as it is".to_string(),
        format!("/// the boot checks {} before it says the database is open", misread("\u{2014}")),
        format!("let _ = \"a {} b\";", misread("\u{2192}")),
        format!("// {} a table's rule", misread("\u{2500}\u{2500}\u{2500}")),
        format!("caf\u{e9} and caf{}", misread("\u{e9}")),
        format!("see {} 4", misread("\u{a7}")),
        "the boot checks \u{2014} before it says \u{2192} \u{2500}\u{2500}\u{2500} caf\u{e9} \u{a7} 4".to_string(),
        "p\u{e2}te, \u{c2}me, \u{c3}n, \u{20ac} 5".to_string(),
    ]
    .join("\n")
}

// ─── Text holds no control byte ─────────────────────────────────────────────

/// Where [`text_holds_no_control_bytes`] reads, from the repository root, and
/// the extensions of the files it reads in each: the sources and manifests of
/// every crate, the gates and the fuzz targets, and the book's pages.
const CONTROL_BYTE_DIRS: &[(&str, &[&str])] =
    &[("crates", &["rs", "toml"]), ("xtask", &["rs", "toml"]), ("fuzz", &["rs", "toml"]), ("docs/book/src", &["md"])];

/// NO SOURCE, MANIFEST OR BOOK PAGE HOLDS A CONTROL BYTE (ledger L-2149). A
/// test file held a literal NUL inside a byte string, where the code it
/// mirrored writes the escape `\0`: the bytes agreed and its tests passed,
/// but grep answered "Binary file … matches" for the file, a diff showed it
/// as binary, and no gate refused it. Every C0 control byte (0x00 to 0x1F)
/// but the tab and the line feed is refused in the files
/// [`CONTROL_BYTE_DIRS`] names — a carriage return among them, since every
/// such file is kept with LF endings — and is written as its escape instead.
/// The rule proves itself on a fixture first.
fn text_holds_no_control_bytes(root: &Path, findings: &mut Vec<String>) -> String {
    let fixture = control_byte_fixture();
    let found = control_byte_lines(&fixture);
    if found != [2, 3, 4] {
        findings.push(format!(
            "the control-byte rule found {found:?} in its fixture, where lines 2 to 4 hold a control byte and \
             nothing else does: it would certify nothing"
        ));
    }
    let (scanned, sites) = control_byte_sites(root);
    if !sites.is_empty() {
        findings.push(format!(
            "a control byte (0x00 to 0x1F, the tab and the line feed aside) is held at {sites:?}: grep and diff take \
             such a file for binary. Write it as its escape (`\\0`, `\\x07`, `\\r`) in the string that holds it"
        ));
    }
    if scanned < 300 {
        findings.push(format!(
            "the control-byte rule read {scanned} file(s), too few to be the tree's: the walk is broken"
        ));
    }
    format!("control bytes: {scanned} file(s), {} holding one (fixture found)", sites.len())
}

/// How many files [`text_holds_no_control_bytes`] read under `root`, and
/// `path:line` for each line of them that holds a control byte.
fn control_byte_sites(root: &Path) -> (usize, Vec<String>) {
    fn walk(dir: &Path, exts: &[&str], out: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if name != "target" && name != ".git" {
                    walk(&p, exts, out);
                }
            } else if p.extension().and_then(|s| s.to_str()).is_some_and(|x| exts.contains(&x)) {
                out.push(p);
            }
        }
    }
    let mut files = Vec::new();
    for (dir, exts) in CONTROL_BYTE_DIRS {
        walk(&root.join(dir), exts, &mut files);
    }
    let (mut scanned, mut sites) = (0usize, Vec::new());
    for f in &files {
        let Ok(bytes) = fs::read(f) else {
            continue;
        };
        scanned += 1;
        let rel = rel(root, f);
        sites.extend(control_byte_lines(&bytes).into_iter().map(|n| format!("{rel}:{n}")));
    }
    sites.sort();
    (scanned, sites)
}

/// The lines of `bytes`, from 1, that hold a C0 control byte other than the
/// tab and the line feed.
fn control_byte_lines(bytes: &[u8]) -> Vec<usize> {
    bytes
        .split(|&b| b == b'\n')
        .enumerate()
        .filter(|(_, line)| line.iter().any(|&b| b < 0x20 && b != b'\t'))
        .map(|(n, _)| n + 1)
        .collect()
}

/// The rule's own proof, built here so that no file of the tree holds what
/// the rule refuses: lines 2 to 4 hold a NUL inside a byte string, a bell in
/// a comment and a carriage return at a line's end; the rest hold their
/// escapes and a tab, as source does.
fn control_byte_fixture() -> Vec<u8> {
    let mut out = Vec::new();
    for line in [
        b"// a control byte, and its escape".to_vec(),
        [b"h.update(b\"engram-index-set-carry-v1".as_slice(), &[0x00], b"\");"].concat(),
        [b"// rings".as_slice(), &[0x07]].concat(),
        [b"let x = 1;".as_slice(), &[0x0D]].concat(),
        b"h.update(b\"engram-index-set-carry-v1\\0\");".to_vec(),
        [b"\tlet y = \"\\x07\\r\";".as_slice()].concat(),
    ] {
        out.extend_from_slice(&line);
        out.push(b'\n');
    }
    out
}

// ─── A path under the temporary directory is its process's own ─────────────

/// Where [`temp_paths_are_their_processs_own`] reads, from the repository
/// root: every crate, the gates and the fuzz targets.
const TEMP_PATH_DIRS: &[&str] = &["crates", "xtask", "fuzz"];

/// What it does not read: `portbench`, the one benchmark tool that names a
/// working directory under the temporary directory, its paged segments,
/// which a later run of it opens again (`ENGRAM_PORT_OPEN_PAGED`), and
/// which is run by hand, one at a time. The rest of `engram-bench` — its
/// tests, its library's and its other tools' — is read like any crate:
/// `cargo test -p engram-bench` runs its test binaries side by side.
const TEMP_PATH_UNSCANNED: &[&str] = &["crates/engram-bench/src/bin/portbench.rs"];

/// How many lines, from a `temp_dir()`, the statement naming its path is
/// read across: a `format!` of a name, its process id and a counter beside
/// it, and a `push` or `join` of the line after.
const TEMP_PATH_WINDOW: usize = 6;

// ─── Every row-budget checkpoint passes what its rows hold ──────────────────

/// Where the engine's row-budget checkpoint is defined, and the one place
/// that calls it, for the checkpoints that charge the statement's meter.
const HELD_CHECK_RS: &str = "crates/engram-graph/src/interp.rs";

/// EVERY ROW-BUDGET CHECKPOINT PASSES WHAT ITS ROWS HOLD (ledger L-2056). A
/// statement's working memory is counted at the places that materialise it,
/// each through `held_check`, which checks the row budget and the cancel
/// flag and charges the statement's meter with what the rows hold. A
/// checkpoint that checked the row count alone counted nothing, and memory
/// grew past every figure the governor could weigh: on a loaded server the running
/// statements held 11.6 GB no figure named. So no crate calls a checkpoint by
/// the old name, `budget_check`, and the row-count check itself,
/// `row_budget_check`, is called only by `budget_then` in [`HELD_CHECK_RS`],
/// which is called only by `held_check` and by `kept_check`, the top-k heap's
/// checkpoint, whose rows come and go one at a time (ledger L-2408).
fn row_budget_checks_pass_their_bytes(root: &Path, findings: &mut Vec<String>) -> String {
    let fixture = "fn f(g: &Graph, rows: &[Row]) {\n    budget_check(g, rows.len())?;\n    // budget_check(g, 1)\n    \
                   held_check(g, &mut c, rows.len(), || 8)?;\n    crate::interp::budget_check(g, 2)?;\n}\n";
    let found: Vec<usize> = bare_row_checks(fixture, "budget_check");
    if found != [2, 5] {
        findings.push(format!(
            "the held-check rule found bare row-budget checks on lines {found:?} of its fixture, where they are on \
             lines [2, 5] and nowhere else: it would certify nothing"
        ));
    }
    let mut files = Vec::new();
    crate::rust_files(&root.join("crates"), &mut files);
    let (mut scanned, mut sites, mut row_checks, mut thens) = (0usize, Vec::new(), 0usize, 0usize);
    for f in &files {
        let rel = rel(root, f);
        let Ok(text) = fs::read_to_string(f) else {
            continue;
        };
        scanned += 1;
        sites.extend(bare_row_checks(&text, "budget_check").into_iter().map(|n| format!("{rel}:{n}")));
        let direct = bare_row_checks(&text, "row_budget_check");
        if rel == HELD_CHECK_RS {
            row_checks += direct.len();
            thens += bare_row_checks(&text, "budget_then").len();
        } else {
            sites.extend(direct.into_iter().map(|n| format!("{rel}:{n} (row_budget_check)")));
        }
    }
    if !sites.is_empty() {
        findings.push(format!(
            "a row-budget checkpoint passes no bytes, at {sites:?}: call `held_check` with a charge and what one \
             row holds, so the statement's meter counts what the place materialises"
        ));
    }
    // Its definition and its one call, in `budget_then`; and that called by
    // `held_check` and `kept_check` alone (its definition, generic, is not
    // named as a call).
    if row_checks != 2 {
        findings.push(format!(
            "{HELD_CHECK_RS} names `row_budget_check` {row_checks} time(s), where it is defined once and called \
             once, by `budget_then`: a checkpoint there passes no bytes"
        ));
    }
    if thens != 2 {
        findings.push(format!(
            "{HELD_CHECK_RS} calls `budget_then` {thens} time(s), where `held_check` and `kept_check` call it once \
             each: a checkpoint there passes no bytes"
        ));
    }
    format!("held checks: {scanned} source file(s), {} bare (fixture found)", sites.len())
}

/// The lines of `text` that name `name(` as a call or a definition, outside
/// comments, and not as the tail of a longer name: `row_budget_check` is not
/// `budget_check`.
fn bare_row_checks(text: &str, name: &str) -> Vec<usize> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let code = line.split("//").next().unwrap_or("");
        let mut from = 0;
        while let Some(at) = code[from..].find(name) {
            let start = from + at;
            let end = start + name.len();
            let before = code[..start].chars().next_back();
            let longer = before.is_some_and(|c| c.is_alphanumeric() || c == '_');
            let called = code[end..].trim_start().starts_with('(');
            if !longer && called {
                out.push(i + 1);
                break;
            }
            from = end;
        }
    }
    out
}

// ─── A road hands an error on lifted, not wrapped ───────────────────────────

/// The engine's sources, whose roads hand on what a graph primitive or an
/// expression answered.
const WRAPPING_DIR: &str = "crates/engram-graph/src";

/// The direct wrappings each file of [`WRAPPING_DIR`] may hold, at most, by
/// its path under it: what each held when the rule was written (ledger
/// L-2650), and four files that came after it, whose errors the statement's
/// end lifts. A file not listed may hold none.
const WRAPPINGS_HELD: &[(&str, usize)] = &[
    ("batch.rs", 106),
    ("export.rs", 1),
    ("far_ends/stage.rs", 1),
    ("federation.rs", 2),
    ("interp.rs", 11),
    ("pipeline.rs", 33),
    ("pipeline/newest_k.rs", 3),
    ("pipeline/newest_walk.rs", 2),
    ("pipeline/start_key.rs", 3),
    ("schema.rs", 1),
    ("vectorized.rs", 14),
];

/// How a direct wrapping is spelled, once a source's comments and
/// whitespace are taken out and a trailing comma with them.
const WRAPPING_SPELLINGS: &[&str] = &[
    "map_err(RunError::Graph)",
    "map_err(RunError::Eval)",
    "map_err(crate::RunError::Graph)",
    "map_err(crate::RunError::Eval)",
    "map_err(crate::interp::RunError::Graph)",
    "map_err(crate::interp::RunError::Eval)",
];

/// A ROAD HANDS AN ERROR ON LIFTED, NOT WRAPPED, FROM HERE (ledger L-2650).
/// `RunError::from` lifts a graph's or an expression's refusal past the
/// statement's share, stop at its flag and denial out as the statement's
/// own; `map_err(RunError::Graph)` and `map_err(RunError::Eval)` wrap them,
/// and what matched a kind missed them: a refusal reached its client as an
/// execution failure no driver runs again, and a read's give-up was not
/// taken for one. A statement's end answers its error lifted, and what
/// matches a kind reads it lifted; and no file of [`WRAPPING_DIR`] holds
/// more direct wrappings than [`WRAPPINGS_HELD`] lets it, so none is added.
/// It proves itself on a fixture first.
fn wrappings_do_not_grow(root: &Path, findings: &mut Vec<String>) -> String {
    let fixture = "fn f() {\n    g().map_err(RunError::Graph)?;\n    // g().map_err(RunError::Graph)?;\n    \
                   g().map_err(RunError::from)?;\n    e().map_err(crate::interp::RunError::Eval)?;\n    g().map_err(\n        \
                   RunError::Graph,\n    )?;\n}\n";
    let found = direct_wrappings(fixture);
    if found != 3 {
        findings.push(format!(
            "the wrapping rule found {found} direct wrapping(s) in its fixture, where it holds 3: it would certify \
             nothing"
        ));
    }
    let dir = root.join(WRAPPING_DIR);
    let mut files = Vec::new();
    crate::rust_files(&dir, &mut files);
    let (mut scanned, mut held) = (0usize, 0usize);
    let mut seen = BTreeSet::new();
    for f in &files {
        let under = rel(&dir, f);
        let Ok(text) = fs::read_to_string(f) else {
            continue;
        };
        scanned += 1;
        let n = direct_wrappings(&text);
        held += n;
        let allowed = WRAPPINGS_HELD.iter().find(|(file, _)| *file == under).map_or(0, |(_, n)| *n);
        if WRAPPINGS_HELD.iter().any(|(file, _)| *file == under) {
            seen.insert(under.clone());
        }
        if n > allowed {
            findings.push(format!(
                "{WRAPPING_DIR}/{under} wraps a graph's or an expression's error directly {n} time(s), past the \
                 {allowed} it may: hand it on with `RunError::from`, or `?`, which lift a refusal for memory, a \
                 stop and a denial out as the statement's own (ledger L-2650)"
            ));
        }
    }
    for (file, _) in WRAPPINGS_HELD {
        if !seen.contains(*file) {
            findings.push(format!(
                "{WRAPPING_DIR}/{file} is listed in the wrapping rule's allowance and is not there: take it off"
            ));
        }
    }
    format!("wrappings: {scanned} source file(s), {held} direct (fixture found)")
}

/// How many direct wrappings `text` holds, spelled as
/// [`WRAPPING_SPELLINGS`], outside comments.
fn direct_wrappings(text: &str) -> usize {
    let code: String = text.lines().map(|line| line.split("//").next().unwrap_or("")).collect();
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    let code = code.replace(",)", ")");
    WRAPPING_SPELLINGS.iter().map(|s| code.matches(s).count()).sum()
}

/// No path a source names under the system temporary directory is one that
/// every run of it shares (ledger L-1727, from L-1529). Every tree and every
/// agent on the machine runs its tests under the one temporary directory,
/// so a fixed name there is one directory for every run of a binary at
/// once: one run's `into_paged` wrote segments that another run's start
/// removed, and two to three of four tests failed. The rule reads every
/// source under [`TEMP_PATH_DIRS`] but [`TEMP_PATH_UNSCANNED`] and refuses
/// each `temp_dir()` that names a path — joined directly, or bound to a name
/// a path is then pushed or joined onto — in a statement holding no process
/// id (`std::process::id()`). A `temp_dir()` handed on as an argument names
/// nothing and is not read. It proves itself on a fixture first.
fn temp_paths_are_their_processs_own(root: &Path, findings: &mut Vec<String>) -> String {
    let found = shared_temp_paths(TEMP_PATH_FIXTURE);
    if found != TEMP_PATH_FIXTURE_LINES {
        findings.push(format!(
            "the temporary-path rule found {found:?} in its fixture, where lines {TEMP_PATH_FIXTURE_LINES:?} name a \
             path every run shares and nothing else does: it would certify nothing"
        ));
    }
    let mut files = Vec::new();
    for dir in TEMP_PATH_DIRS {
        crate::rust_files(&root.join(dir), &mut files);
    }
    let (mut scanned, mut named, mut sites) = (0usize, 0usize, Vec::new());
    for f in &files {
        let rel = rel(root, f);
        if TEMP_PATH_UNSCANNED.iter().any(|u| rel.starts_with(u)) {
            continue;
        }
        let Ok(text) = fs::read_to_string(f) else {
            continue;
        };
        scanned += 1;
        named += text.lines().map(|l| blank_literals(l).matches("temp_dir()").count()).sum::<usize>();
        sites.extend(shared_temp_paths(&text).into_iter().map(|n| format!("{rel}:{n}")));
    }
    if !sites.is_empty() {
        findings.push(format!(
            "a path under the system temporary directory is named the same for every run, at {sites:?}: every tree \
             and every agent on the machine shares that directory, so two runs of the binary at once write and \
             remove each other's files. Name it with the process id: join the temporary directory to \
             `format!(\"engram-<what>-{{}}\", std::process::id())`"
        ));
    }
    if scanned < 300 {
        findings.push(format!(
            "the temporary-path rule read {scanned} file(s), too few to be the tree's: the walk is broken"
        ));
    }
    format!("temporary paths: {scanned} file(s), {named} temp_dir() call(s), {} shared (fixture found)", sites.len())
}

/// The lines, from 1, of `text` whose `temp_dir()` names a path every run
/// shares ([`temp_paths_are_their_processs_own`]). Literals and comments
/// are blanked first ([`blank_literals`]), so a name the rule reads is
/// code, and a process id in a `format!` is its argument.
fn shared_temp_paths(text: &str) -> Vec<usize> {
    const CALL: &str = "temp_dir()";
    let code: Vec<String> = text.lines().map(blank_literals).collect();
    let mut out = Vec::new();
    for (i, line) in code.iter().enumerate() {
        let Some(at) = line.find(CALL) else {
            continue;
        };
        let window = code[i..(i + TEMP_PATH_WINDOW).min(code.len())].join("\n");
        let after = window[at + CALL.len()..].trim_start();
        // Joined directly: the statement runs to its `;`.
        let statement = if after.starts_with(".join(") {
            Some(through_semicolon(&window[at..]))
        } else {
            // Bound to a name, and a path pushed or joined onto it after.
            // From the binding through the statement that pushes or joins.
            temp_dir_binding(&line[..at], &line[at + CALL.len()..]).and_then(|name| {
                let rest = &window[line.len()..];
                [".push(", ".join("]
                    .iter()
                    .filter_map(|m| find_after_name(rest, &name, m))
                    .min()
                    .map(|end| format!("{}{}", &window[..line.len() + end], through_semicolon(&rest[end..])))
            })
        };
        if statement.is_some_and(|s| !s.contains("process::id")) {
            out.push(i + 1);
        }
    }
    out
}

/// `text` up to and with its first `;`, or all of it.
fn through_semicolon(text: &str) -> String {
    match text.find(';') {
        Some(end) => text[..=end].to_string(),
        None => text.to_string(),
    }
}

/// The name a `let` binds `temp_dir()` to, alone: `before` is the line up to
/// the call, `after` the rest of it.
fn temp_dir_binding(before: &str, after: &str) -> Option<String> {
    if after.trim() != ";" {
        return None;
    }
    let before = before.trim();
    let before = before.strip_suffix("std::env::").or_else(|| before.strip_suffix("env::")).unwrap_or(before);
    let binding = before.trim_end().strip_suffix('=')?.trim_end();
    let binding = binding.strip_prefix("let ")?.trim_start();
    let binding = binding.strip_prefix("mut ").unwrap_or(binding).trim_start();
    let name = binding.split(':').next()?.trim();
    (!name.is_empty() && name.chars().all(|c| c.is_alphanumeric() || c == '_')).then(|| name.to_string())
}

/// Where in `text` the first `name` followed by `method` ends, `name` a whole
/// identifier there.
fn find_after_name(text: &str, name: &str, method: &str) -> Option<usize> {
    let needle = format!("{name}{method}");
    let mut from = 0;
    while let Some(at) = text[from..].find(&needle) {
        let start = from + at;
        let whole = text[..start].chars().next_back().is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        if whole {
            return Some(start + needle.len());
        }
        from = start + needle.len();
    }
    None
}

/// The lines of [`TEMP_PATH_FIXTURE`] that name a path every run shares: a
/// fixed name joined, pushed, joined on the line after, joined to a binding
/// on the line after, and a name handed in.
const TEMP_PATH_FIXTURE_LINES: [usize; 5] = [2, 3, 8, 18, 20];

/// The rule's own proof. Its lines are literals of this file, so the rule
/// reading this file reads none of them.
const TEMP_PATH_FIXTURE: &str = concat!(
    "fn shared(name: &str, build: &Path) {\n",
    "    let d = std::env::temp_dir().join(\"engram-fixed\");\n",
    "    let mut p = std::env::temp_dir();\n",
    "    p.push(\"engram-fixed-too\");\n",
    "    let own = std::env::temp_dir().join(format!(\"engram-own-{}\", std::process::id()));\n",
    "    let mut q = std::env::temp_dir();\n",
    "    q.push(format!(\"engram-own-{}\", std::process::id()));\n",
    "    let r = std::env::temp_dir()\n",
    "        .join(\"engram-fixed-three\");\n",
    "    let s = std::env::temp_dir().join(format!(\n",
    "        \"engram-own-{}-{}\",\n",
    "        std::process::id(),\n",
    "        N.fetch_add(1, Ordering::Relaxed)\n",
    "    ));\n",
    "    let same = same_filesystem(&std::env::temp_dir(), build);\n",
    "    // std::env::temp_dir().join(\"in a comment\")\n",
    "    let t = \"std::env::temp_dir().join(\\\"in a literal\\\")\";\n",
    "    let dir = std::env::temp_dir();\n",
    "    let path = dir.join(\"engram_sst_m0_roundtrip.seg\");\n",
    "    let named = std::env::temp_dir().join(name);\n",
    "}\n",
);

// ─── The audit crate cannot reach a query value ─────────────────────────────

/// `engram-audit` must not depend — directly or through any workspace crate —
/// on the query layer (security plan §5.1). "No user data enters a record" is
/// then structural: a `Value` is not a type the audit crate can name, so it
/// cannot be encoded into a record however a caller tries.
fn audit_cannot_reach_a_value(root: &Path, findings: &mut Vec<String>) -> String {
    const FORBIDDEN: &[&str] = &["engram-cypher", "engram-graph", "engram-bolt", "engram-server"];
    let deps_of = |krate: &str| -> Vec<String> {
        let Ok(text) = fs::read_to_string(root.join("crates").join(krate).join("Cargo.toml")) else {
            return Vec::new();
        };
        let mut in_deps = false;
        let mut out = Vec::new();
        for line in text.lines() {
            let t = line.trim();
            if t.starts_with('[') {
                in_deps = t == "[dependencies]";
                continue;
            }
            if in_deps && t.starts_with("engram-") {
                if let Some(name) = t.split(['.', ' ', '=']).next() {
                    out.push(name.to_string());
                }
            }
        }
        out
    };
    let mut seen = std::collections::BTreeSet::new();
    let mut todo = vec!["engram-audit".to_string()];
    while let Some(k) = todo.pop() {
        for d in deps_of(&k) {
            if seen.insert(d.clone()) {
                todo.push(d);
            }
        }
    }
    if seen.is_empty() {
        findings.push(
            "engram-audit's dependency closure is empty — the manifest was not read, so this \
             check proves nothing"
                .into(),
        );
    }
    for f in FORBIDDEN {
        if seen.contains(*f) {
            findings.push(format!(
                "engram-audit reaches `{f}`: a query value could be encoded into an audit record"
            ));
        }
    }
    format!(
        "engram-audit's workspace closure [{}] reaches none of {FORBIDDEN:?}",
        seen.into_iter().collect::<Vec<_>>().join(", ")
    )
}

// ─── One namespace registry on the serving path ─────────────────────────────

/// The crates a network client's statements run through.
const SERVING: &[&str] = &[
    "crates/engram-server/src/",
    "crates/engram-bolt/src/",
    "crates/engram-graph/src/",
    "crates/engram-store/src/",
];

/// `NamespaceRegistry::new` appears EXACTLY ONCE in the serving crates' non-test
/// code (security plan §4.7). The system-write capability is minted once per
/// registry LINEAGE; a second construction is a second lineage, which is a
/// second system writer — and "once" would be a comment, not a rule.
fn one_registry(root: &Path, findings: &mut Vec<String>) -> String {
    const CTOR: &str = "NamespaceRegistry::new(";
    let mut files = Vec::new();
    crate::rust_files(&root.join("crates"), &mut files);
    let mut sites = Vec::new();
    for f in &files {
        let rel = rel(root, f);
        if !SERVING.iter().any(|c| rel.starts_with(c)) {
            continue;
        }
        let Ok(text) = fs::read_to_string(f) else {
            continue;
        };
        for (n, line) in non_test_lines(&text) {
            let code = blank_literals(line);
            if code.contains(CTOR) && !code.trim_start().starts_with("//") {
                sites.push(format!("{rel}:{n}"));
            }
        }
    }
    if sites.len() != 1 {
        findings.push(format!(
            "`{CTOR}..)` must appear exactly once in the serving crates' non-test code, and \
             appears {} time(s): {sites:?}. One registry lineage is one system writer.",
            sites.len()
        ));
    }
    format!("namespace registry constructed at {}", sites.join(", "))
}

// ─── One materialisation site ───────────────────────────────────────────────

/// Where the read path may BUILD a node or relationship value: the one
/// function authorization below the statement strips a denied property in.
const MATERIALISE: &str = "crates/engram-graph/src/materialise.rs";

/// `Value::Node { … }` and `Value::Rel { … }` are built only in
/// [`MATERIALISE`] (security milestone §4.5). A value built anywhere else in
/// the engine would carry every property of its entity, whatever the session
/// may read — the control decays the first time someone adds a planner, unless
/// a gate says so. Destructuring (`let`, `match` arms, `matches!`) is not
/// building and is not counted. The rule proves itself on a fixture first: a
/// scanner that finds nothing proves nothing.
fn one_materialisation_site(root: &Path, findings: &mut Vec<String>) -> String {
    const FIXTURE: &str = concat!(
        "fn built() -> Value {\n",
        "    Value::Node { id: 1, labels: Vec::new(), props: m }\n",
        "}\n",
        "fn read(v: &Value) {\n",
        "    if let Value::Node { id, .. } = v {}\n",
        "    match v { Value::Rel { id, .. } => {} _ => {} }\n",
        "    let _ = matches!(v, Value::Node { .. });\n",
        "}\n",
    );
    let found = value_constructions(FIXTURE);
    if found != [2] {
        findings.push(format!(
            "the materialisation rule found {found:?} in its fixture, where one construction is on \
             line 2: it would certify nothing"
        ));
    }
    let mut files = Vec::new();
    crate::rust_files(&root.join("crates").join("engram-graph").join("src"), &mut files);
    let (mut inside, mut outside) = (0usize, Vec::new());
    for f in &files {
        let rel = rel(root, f);
        let Ok(text) = fs::read_to_string(f) else {
            continue;
        };
        for n in value_constructions(&text) {
            if rel == MATERIALISE {
                inside += 1;
            } else {
                outside.push(format!("{rel}:{n}"));
            }
        }
    }
    if !outside.is_empty() {
        findings.push(format!(
            "a node or relationship value is built outside {MATERIALISE}, where a denied property \
             is stripped: {outside:?}. Build it with `crate::materialise::node` or `rel`."
        ));
    }
    if inside == 0 {
        findings.push(format!("{MATERIALISE} builds no value: the rule is checking the wrong file"));
    }
    format!(
        "value constructions: {inside} in materialise.rs, {} elsewhere (fixture found)",
        outside.len()
    )
}

// ─── One charged way to the function registry ───────────────────────────────

/// Where the expression evaluator's function registry is.
const EVALUATOR: &str = "crates/engram-cypher/src/eval.rs";

/// The registry, uncharged: what a built-in answers, with nothing charged for what it builds.
const UNCHARGED: &str = "call_function_uncharged(";

/// The functions of [`EVALUATOR`] that may call [`UNCHARGED`] (ledger L-2367): the charged call every evaluator
/// reaches the registry by, the probe that asks whether a name is a built-in (which builds nothing), and the
/// registry itself, whose `toFloatList()` and `toIntegerList()` convert a list a value at a time.
const MAY_CALL_UNCHARGED: &[&str] = &["fn call_charged(", "pub fn is_known_function(", "fn call_function_unheld("];

/// A built-in is reached only through the charged call (ledger L-2367). The columnar evaluator once reached the
/// registry past every charge, through `apply_scalar_fn`, and a predicate built a million values a row under a
/// 10,000-value allowance, told nothing to the statement's memory meter. The registry is private to its module;
/// this holds that, inside the module, only [`MAY_CALL_UNCHARGED`] call it, that it stays private, and that
/// `apply_scalar_fn`, the columnar evaluator's way in, goes through the charged call. The next evaluator that
/// applies a built-in cannot reach it uncharged. The rule proves itself on a fixture first.
fn built_ins_are_reached_only_charged(root: &Path, findings: &mut Vec<String>) -> String {
    const FIXTURE: &str = concat!(
        "fn call_charged(name: &str) -> Value {\n",
        "    call_function_uncharged(name)\n",
        "}\n",
        "pub fn apply_scalar_fn(name: &str) -> Value {\n",
        "    call_function_uncharged(name)\n",
        "}\n",
        "fn call_function_uncharged(name: &str) -> Value {\n",
        "    // call_function_uncharged(name) is said here, and is no call\n",
        "    answer(name)\n",
        "}\n",
    );
    let (allowed, outside) = uncharged_calls(FIXTURE);
    if allowed != 1 || outside != [5] {
        findings.push(format!(
            "the charged-call rule found {allowed} allowed call(s) and {outside:?} outside in its fixture, where \
             one is allowed and line 5 is outside: it would certify nothing"
        ));
    }
    let Ok(text) = fs::read_to_string(root.join(EVALUATOR)) else {
        findings.push(format!("{EVALUATOR} could not be read"));
        return "charged built-ins: not checked".to_string();
    };
    let (allowed, outside) = uncharged_calls(&text);
    if !outside.is_empty() {
        findings.push(format!(
            "{EVALUATOR} calls the uncharged function registry outside {MAY_CALL_UNCHARGED:?}, at line(s) \
             {outside:?}: a built-in reached that way builds past the statement's list allowance and its memory \
             meter. Call `call_charged` (ledger L-2367)."
        ));
    }
    if allowed == 0 {
        findings.push(format!("{EVALUATOR} calls no `{UNCHARGED}..)`: the rule is checking the wrong file"));
    }
    let definitions: Vec<&str> =
        text.lines().map(str::trim_start).filter(|l| l.contains("fn call_function_uncharged(")).collect();
    if definitions.len() != 1 || !definitions.first().is_some_and(|d| d.starts_with("fn call_function_uncharged(")) {
        findings.push(format!(
            "the uncharged function registry is defined as {definitions:?} in {EVALUATOR}: it must be defined once, \
             as the private `fn call_function_uncharged(`, so that nothing outside that module can reach it"
        ));
    }
    let scalar = function_body(&text, "pub fn apply_scalar_fn(").unwrap_or_default();
    if !scalar.iter().any(|l| l.contains("call_charged(")) || scalar.iter().any(|l| l.contains(UNCHARGED)) {
        findings.push(format!(
            "`apply_scalar_fn` in {EVALUATOR}, the columnar evaluator's way to a built-in, does not go through \
             `call_charged`"
        ));
    }
    format!(
        "charged built-ins: {allowed} uncharged call(s) inside {} reviewed function(s) of eval.rs, {} elsewhere, \
         apply_scalar_fn charged (fixture found)",
        MAY_CALL_UNCHARGED.len(),
        outside.len()
    )
}

/// The calls of [`UNCHARGED`] in `text`'s code, outside comments, literals and its own definition: how many are
/// inside [`MAY_CALL_UNCHARGED`], and the lines of those outside.
fn uncharged_calls(text: &str) -> (usize, Vec<usize>) {
    let lines: Vec<&str> = text.lines().collect();
    let reviewed: Vec<std::ops::Range<usize>> =
        MAY_CALL_UNCHARGED.iter().filter_map(|d| function_span(&lines, d)).collect();
    let (mut allowed, mut outside) = (0usize, Vec::new());
    for (n, line) in non_test_lines(text) {
        let code = blank_literals(line);
        let code = code.split("//").next().unwrap_or_default();
        if !code.contains(UNCHARGED) || code.contains("fn call_function_uncharged(") {
            continue;
        }
        if reviewed.iter().any(|r| r.contains(&(n - 1))) {
            allowed += 1;
        } else {
            outside.push(n);
        }
    }
    (allowed, outside)
}

// ─── The write choke point ──────────────────────────────────────────────────

/// Where the graph's mutation primitives live.
const PRIMITIVES_FILE: &str = "crates/engram-graph/src/lib.rs";

/// The graph's mutation primitives (remediation plan H3). Each asks the write
/// choke point, `access::authorize_write`, before it touches a row.
const MUTATION_PRIMITIVES: &[&str] = &[
    "create_node",
    "create_rel",
    // `set_prop` and `set_prop_in_map` (a map SET's entry, ledger L-2374) are its two ways in.
    "set_prop_counted",
    "set_props",
    "add_labels",
    "remove_labels",
    "delete_node",
    "delete_rel",
];

/// Every other function of `engram-graph` that writes to the store, each
/// reviewed: `(file, function, what it writes and why no statement's write
/// reaches an entity through it past the choke point)`. A new function that
/// writes is refused until it is a primitive that asks the choke point, or is
/// reviewed onto this list.
const STORE_WRITERS: &[(&str, &str, &str)] = &[
    (
        "crates/engram-graph/src/lost_entity_tests.rs",
        "lose",
        "a unit test's loss of a node's record, compiled for tests alone: no statement reaches it",
    ),
    (
        "crates/engram-graph/src/lib.rs",
        "store_put",
        "the write funnel itself: every row a function on this list or a primitive writes goes through it",
    ),
    (
        "crates/engram-graph/src/lib.rs",
        "store_put_volatile",
        "the funnel for the adjacency guard row, which only the relationship primitives write",
    ),
    ("crates/engram-graph/src/lib.rs", "store_delete_w", "the delete funnel, as store_put is the write one"),
    (
        "crates/engram-graph/src/lib.rs",
        "store_delete_w_checked",
        "the delete funnel refused when the key view refused the delete, for a primitive that records what it deleted",
    ),
    (
        "crates/engram-graph/src/lib.rs",
        "store_delete_w_admitted",
        "the delete funnel's body, which both funnels call: the store's delete, and whether the key view admitted it",
    ),
    ("crates/engram-graph/src/lib.rs", "next_id", "an id reservation row: a counter, no entity"),
    ("crates/engram-graph/src/lib.rs", "token", "a name's token and reverse-token rows: a dictionary, no entity"),
    (
        "crates/engram-graph/src/lib.rs",
        "dict_mode",
        "the one-way flag that the name dictionary is keyed: no entity",
    ),
    (
        "crates/engram-graph/src/columns.rs",
        "blind_update",
        "a SEARCHABLE column's blind-index rows, called only by the primitives after they are authorized",
    ),
    (
        "crates/engram-graph/src/columns.rs",
        "rewrite_batch",
        "an administrator's column-encryption backfill (`encrypt_existing`) and its reverse under dual control \
         (`decrypt_existing`): re-seals or opens the stored values of one property, changing none, run by the \
         server's administration and never by a session's statement",
    ),
    (
        "crates/engram-graph/src/columns.rs",
        "shred_blind_rows_with",
        "a shredded column's blind-index rows, deleted in the commit that records the shred: run by the \
         server's administration once DROP COLUMN KEY … CASCADE is approved, never by a session's statement",
    ),
    (
        "crates/engram-graph/src/schema.rs",
        "create_index_now",
        "an index definition row, at once or into an explicit transaction's COMMIT (ledger L-2370): schema, \
         authorized as SCHEMA",
    ),
    (
        "crates/engram-graph/src/schema.rs",
        "create_constraint_in_txn",
        "a constraint's definition and its markers over the existing population: schema, authorized as SCHEMA",
    ),
    (
        "crates/engram-graph/src/schema.rs",
        "declare_and_build_constraint",
        "a building constraint's definition row and the constraint epoch it bumps (online build, A8): schema, \
         authorized as SCHEMA",
    ),
    (
        "crates/engram-graph/src/schema.rs",
        "build_constraint",
        "a building constraint's markers over the existing population, batch by batch, and its row flipped to \
         built (online build, A8): schema, authorized as SCHEMA; the population's rows are only read",
    ),
    (
        "crates/engram-graph/src/schema.rs",
        "drop_index_now",
        "an index definition's removal, at once or into an explicit transaction's COMMIT (ledger L-2370): schema",
    ),
    (
        "crates/engram-graph/src/schema.rs",
        "drop_constraint_rows",
        "a constraint's definition and markers, into the transaction installed: its own, or an explicit \
         transaction's COMMIT (ledger L-2370): schema",
    ),
    (
        "crates/engram-graph/src/schema.rs",
        "commit_schema_owned",
        "an explicit transaction's COMMIT deleting its schema intent row (ledger L-2370): the catalogue's own \
         bookkeeping, no entity",
    ),
    (
        "crates/engram-graph/src/schema.rs",
        "revert_schema_prepare",
        "a failed COMMIT's schema intent row deleted once its constraints are dropped (ledger L-2370): the \
         catalogue's own bookkeeping, no entity",
    ),
    (
        "crates/engram-graph/src/schema.rs",
        "write_schema_intent",
        "an explicit transaction's COMMIT listing the constraints it builds (ledger L-2370): the catalogue's own \
         bookkeeping, no entity",
    ),
    (
        "crates/engram-graph/src/schema.rs",
        "recover_schema_intents",
        "a stopped COMMIT's schema intent row deleted at a graph's opening or the maintenance (ledger L-2370): the \
         catalogue's own bookkeeping, no entity",
    ),
    (
        "crates/engram-graph/src/schema.rs",
        "upgrade_constraint_markers",
        "a boot-time rewrite of constraint markers to their current format: no entity",
    ),
    (
        "crates/engram-graph/src/schema.rs",
        "rebuild_constraint_markers_after_bulk",
        "the markers of a bulk load, rebuilt from its population: no entity",
    ),
    ("crates/engram-graph/src/schema.rs", "bump_constraint_epoch", "the constraint epoch row: a counter"),
    (
        "crates/engram-graph/src/schema.rs",
        "enforce_marker",
        "a uniqueness marker, placed by a primitive after it is authorized",
    ),
    (
        "crates/engram-graph/src/schema.rs",
        "remove_owned_markers",
        "the markers of an entity a primitive is deleting or relabelling, or of a property it is setting \
         (`remove_constraint_markers`, `move_constraint_markers`), after it is authorized",
    ),
    (
        "crates/engram-graph/src/schema.rs",
        "key_constraint_markers_in_view",
        "the row recording that a graph's uniqueness markers are all keyed (remediation plan M23): no entity",
    ),
    (
        "crates/engram-graph/src/schema.rs",
        "key_marker_batch",
        "a uniqueness marker moved from its unkeyed digest to its keyed one by the keying step a sealed store's \
         graph takes before it serves (M23), for the owner whose stored tuple it digests: no entity, and never \
         run by a session's statement",
    ),
    (
        "crates/engram-graph/src/schema.rs",
        "delete_marker_batch",
        "uniqueness markers of no constraint, deleted by the same keying step: no entity",
    ),
    (
        "crates/engram-graph/src/identity.rs",
        "adopt_identity",
        "a node's imported-identity index rows (ledger L-2348) and the graph's one-way identity flag: no record, \
         property or label membership. A statement reaches it by `engram.identity.adopt`, and it asks the choke \
         point itself, as a write to the node that adds nothing, before it touches a row",
    ),
    (
        "crates/engram-graph/src/identity.rs",
        "forget_identity",
        "a node's imported-identity index rows, deleted inside `delete_node` after that primitive is authorized",
    ),
    (
        "crates/engram-graph/src/follower.rs",
        "follower_put_mark",
        "a follower stream's mark row (ledger L-2349): kv, no record, property or membership; written by \
         `follower_note_applied` and `follower_advance` alone",
    ),
    (
        "crates/engram-graph/src/follower.rs",
        "follower_note_applied",
        "a follower replay's applied-seq row, in the replay's own commit (ledger L-2349): kv, no record, property \
         or membership. Reached only from a BEGIN naming `engram.follower`, which the server lets only the \
         follower role of the graph's realm name (`SessionPolicy::may_replay`); the replay's own writes go \
         through the primitives as any statement's",
    ),
    (
        "crates/engram-graph/src/follower.rs",
        "follower_advance",
        "a follower stream's mark raised and the seq rows under it deleted (ledger L-2349): kv, no entity. \
         Reached by `engram.follower.advance`, which the server runs for the follower role of the graph's realm \
         alone",
    ),
];

/// Every store write in `engram-graph` is a mutation primitive's — each of
/// which asks the write choke point — or a reviewed function's (remediation
/// plan H3), as the materialisation rule holds value construction to one
/// site. A write reached by a new planner, procedure or bulk path that skips
/// the choke point would write past the session's scope, and the first sign
/// would be a `DENY WRITE` that forbade nothing — so a function that writes
/// the store (the write funnels `store_put`, `store_put_volatile`,
/// `store_delete_w` and its checked and admitted forms, or a store's `put`,
/// `put_unlogged`, `put_volatile` or
/// `delete`, or the `_noting` form of one) is refused unless it is on
/// [`MUTATION_PRIMITIVES`] and asks `authorize_write`, or is reviewed onto
/// [`STORE_WRITERS`]. A listed function that no longer writes is stale, and
/// refused too. The rule proves itself on a fixture first.
fn every_store_write_is_a_primitive_or_reviewed(root: &Path, findings: &mut Vec<String>) -> String {
    const FIXTURE: &str = concat!(
        "fn set_prop(&self) -> R {\n",
        "    self.store_put(&self.nodes, k, v)?;\n",
        "}\n",
        "fn delete_rel(&self) -> R {\n",
        "    access::authorize_write(op)?;\n",
        "    self.store_delete_w(&self.rels, k);\n",
        "}\n",
        "fn sneaky(&self) {\n",
        "    let t = \"self.store.put(\"; // self.store.put(a, b)\n",
        "    self.store\n        .put(&self.nodes, k, v);\n",
        "}\n",
        "fn store_put(&self) { self.store.put(p, b, v) }\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    fn builds() { g.store_put(p, b, v); }\n",
        "}\n",
    );
    let found = store_writers(FIXTURE);
    let want = [("set_prop", false), ("delete_rel", true), ("sneaky", false), ("store_put", false)];
    let got: Vec<(&str, bool)> = found.iter().map(|(f, asks)| (f.as_str(), *asks)).collect();
    if got != want {
        findings.push(format!(
            "the write choke-point rule found {got:?} in its fixture, where four functions write and only \
             delete_rel asks the choke point: it would certify nothing"
        ));
    }
    let mut files = Vec::new();
    crate::rust_files(&root.join("crates").join("engram-graph").join("src"), &mut files);
    let (mut primitives, mut reviewed, mut unreviewed) = (0usize, 0usize, Vec::new());
    let mut seen: Vec<(String, String)> = Vec::new();
    for f in &files {
        let rel = rel(root, f);
        let Ok(text) = fs::read_to_string(f) else {
            continue;
        };
        for (func, asks) in store_writers(&text) {
            seen.push((rel.clone(), func.clone()));
            if rel == PRIMITIVES_FILE && MUTATION_PRIMITIVES.contains(&func.as_str()) {
                primitives += 1;
                if !asks {
                    findings.push(format!(
                        "the mutation primitive `{func}` in {rel} writes the store without asking the write \
                         choke point: call `access::authorize_write` before it touches a row"
                    ));
                }
            } else if STORE_WRITERS.iter().any(|(file, name, _)| *file == rel && *name == func) {
                reviewed += 1;
            } else {
                unreviewed.push(format!("{rel}::{func}"));
            }
        }
    }
    if !unreviewed.is_empty() {
        findings.push(format!(
            "these functions write the store and are neither a mutation primitive that asks the write choke \
             point nor reviewed onto the list of store writers: {unreviewed:?}. Route an entity's write \
             through a primitive, or add the function to STORE_WRITERS with why no statement's write reaches \
             an entity through it."
        ));
    }
    for p in MUTATION_PRIMITIVES {
        if !seen.iter().any(|(f, n)| f == PRIMITIVES_FILE && n == p) {
            findings.push(format!("the mutation primitive `{p}` writes nothing in {PRIMITIVES_FILE}: the rule is checking the wrong file"));
        }
    }
    for (file, name, _) in STORE_WRITERS {
        if !seen.iter().any(|(f, n)| f == file && n == name) {
            findings.push(format!("`{file}::{name}` is listed as a store writer and writes nothing: remove it from STORE_WRITERS"));
        }
    }
    format!(
        "store writes: {primitives} mutation primitive(s) asking the choke point, {reviewed} reviewed writer(s), \
         {} unreviewed (fixture found)",
        unreviewed.len()
    )
}

/// Every function in `text`'s non-test code that writes the store, in order,
/// and whether it calls `authorize_write`. A write is a call of a write
/// funnel (`store_put(`, `store_put_volatile(`, `store_delete_w(`,
/// `store_delete_w_checked(`, `store_delete_w_admitted(`) or of a
/// store method (`.put(`, `.put_unlogged(`, `.put_volatile(`, `.delete(`),
/// whitespace allowed before the dot; a function's own definition is not a
/// call, and literals and comments are blanked first.
fn store_writers(text: &str) -> Vec<(String, bool)> {
    let mut code = String::with_capacity(text.len());
    let kept: std::collections::BTreeMap<usize, &str> = non_test_lines(text).into_iter().collect();
    for (i, _) in text.lines().enumerate() {
        if let Some(line) = kept.get(&(i + 1)) {
            code.push_str(&blank_literals(line));
        }
        code.push('\n');
    }
    let b = code.as_bytes();
    let ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    // Every function's name and body.
    let mut fns: Vec<(String, usize, usize)> = Vec::new();
    let mut from = 0;
    while let Some(at) = code[from..].find("fn ").map(|i| i + from) {
        from = at + 3;
        if at > 0 && ident(b[at - 1]) {
            continue;
        }
        let name: String = code[from..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
        if name.is_empty() {
            continue;
        }
        let (open, semi) = (code[from..].find('{').map(|i| i + from), code[from..].find(';').map(|i| i + from));
        let Some(open) = open.filter(|o| semi.is_none_or(|s| *o < s)) else {
            continue;
        };
        if let Some(end) = matching_brace(b, open) {
            fns.push((name, open, end));
        }
    }
    let calls = [
        "store_put(",
        "store_put_volatile(",
        "store_delete_w(",
        "store_delete_w_checked(",
        "store_delete_w_admitted(",
    ];
    let methods = [
        "put(",
        "put_unlogged(",
        "put_volatile(",
        "delete(",
        "put_noting(",
        "put_unlogged_noting(",
        "delete_noting(",
    ];
    let mut sites = Vec::new();
    for needle in calls {
        for (at, _) in code.match_indices(needle) {
            let before = code[..at].trim_end();
            if (at > 0 && ident(b[at - 1])) || before.ends_with("fn") {
                continue;
            }
            sites.push(at);
        }
    }
    for needle in methods {
        for (at, _) in code.match_indices(needle) {
            if at > 0 && ident(b[at - 1]) {
                continue;
            }
            if code[..at].trim_end().ends_with('.') {
                sites.push(at);
            }
        }
    }
    let mut out: Vec<(String, bool)> = Vec::new();
    let mut hit: Vec<usize> = Vec::new();
    for at in sites {
        // The innermost function around the call.
        if let Some(i) = fns
            .iter()
            .enumerate()
            .filter(|(_, (_, open, end))| *open < at && at < *end)
            .min_by_key(|(_, (_, open, end))| end - open)
            .map(|(i, _)| i)
        {
            if !hit.contains(&i) {
                hit.push(i);
            }
        }
    }
    hit.sort_by_key(|i| fns[*i].1);
    for i in hit {
        let (name, open, end) = &fns[i];
        out.push((name.clone(), code[*open..*end].contains("authorize_write(")));
    }
    out
}

/// The line of every `Value::Node { … }` / `Value::Rel { … }` BUILT in
/// `text`'s non-test code, patterns excluded.
fn value_constructions(text: &str) -> Vec<usize> {
    // Code only: literals and comments blanked, test items dropped, lines
    // kept in place so a byte offset maps to a line.
    let mut code = String::with_capacity(text.len());
    let kept: std::collections::BTreeMap<usize, &str> = non_test_lines(text).into_iter().collect();
    for (i, _) in text.lines().enumerate() {
        if let Some(line) = kept.get(&(i + 1)) {
            code.push_str(&blank_literals(line));
        }
        code.push('\n');
    }
    let b = code.as_bytes();
    let mut out = Vec::new();
    for needle in ["Value::Node", "Value::Rel"] {
        let mut from = 0;
        while let Some(at) = code[from..].find(needle).map(|i| i + from) {
            from = at + needle.len();
            let mut j = from;
            while j < b.len() && b[j].is_ascii_whitespace() {
                j += 1;
            }
            if b.get(j) != Some(&b'{') {
                continue;
            }
            let Some(end) = matching_brace(b, j) else {
                continue;
            };
            if !is_pattern(&code, at, j, end) {
                out.push(code[..at].matches('\n').count() + 1);
            }
        }
    }
    out.sort_unstable();
    out
}

fn matching_brace(b: &[u8], open: usize) -> Option<usize> {
    let mut depth = 0i64;
    for (i, c) in b.iter().enumerate().skip(open) {
        match c {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

/// Whether the braces at `open..=end` after `Value::…` at `at` are a pattern:
/// a rest (`..`) inside, a `=>`, `=`, `|`, guard or `else` after (past any
/// closing brackets), or a `let`/`matches!` before.
fn is_pattern(code: &str, at: usize, open: usize, end: usize) -> bool {
    let inner = code[open + 1..end].trim_end();
    if inner.ends_with("..") && !inner.ends_with("...") {
        return true;
    }
    let rest = code[end + 1..].trim_start_matches(|c: char| c.is_whitespace() || c == ')' || c == ']');
    if rest.starts_with("=>")
        || (rest.starts_with('=') && !rest.starts_with("=="))
        || rest.starts_with('|')
        || rest.starts_with("if ")
        || rest.starts_with("else")
    {
        return true;
    }
    let before = code[..at].trim_end();
    let before = before
        .strip_suffix("Some(")
        .or_else(|| before.strip_suffix("Ok("))
        .or_else(|| before.strip_suffix('&'))
        .unwrap_or(before)
        .trim_end();
    before.ends_with("let") || before.ends_with("matches!(")
}

/// `(line number, line)` of every line outside `#[cfg(test)]` items.
fn non_test_lines(text: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut depth: i64 = 0;
    let mut skip_until: Option<i64> = None;
    let mut pending = false;
    for (n, raw) in text.lines().enumerate() {
        let code = blank_literals(raw);
        let t = code.trim();
        let delta = code.matches('{').count() as i64 - code.matches('}').count() as i64;
        if let Some(d) = skip_until {
            depth += delta;
            if depth <= d {
                skip_until = None;
            }
            continue;
        }
        if t == "#[cfg(test)]" {
            pending = true;
            continue;
        }
        if pending {
            if t.starts_with("#[") || t.is_empty() {
                continue;
            }
            pending = false;
            if delta > 0 {
                skip_until = Some(depth);
            }
            depth += delta;
            continue;
        }
        out.push((n + 1, raw));
        depth += delta;
    }
    out
}

// ─── Fixture pairs ──────────────────────────────────────────────────────────

/// The build of one fixture: `cargo build` in the fixture crate at `dir`,
/// into `build_dir`, with `cargo`'s own toolchain ([`crate::toolchain_env`],
/// read from `var`, the environment), or why that toolchain cannot be told.
fn fixture_build(
    dir: &Path,
    build_dir: &Path,
    cargo: &Path,
    var: &dyn Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<std::process::Command, String> {
    let mut cmd = std::process::Command::new(cargo);
    cmd.args(["build", "--quiet"])
        .envs(crate::toolchain_env(cargo, var)?)
        .env("CARGO_TARGET_DIR", build_dir)
        .current_dir(dir);
    Ok(cmd)
}

/// Where the fixture pairs' crate and its build go: under the target
/// directory cargo was given (`CARGO_TARGET_DIR`, or its other spelling
/// `CARGO_BUILD_TARGET_DIR`, read from `var`, the environment; a relative one
/// against the current directory, as cargo reads it), and under `root`'s own
/// `target` only when none was. A gate run told to build elsewhere then
/// writes nothing into the tree it judges (ledger L-1472): gating a frozen
/// snapshot with its target directory outside it once left 854 MB of fixture
/// build inside the snapshot.
fn fixture_dirs(root: &Path, var: &dyn Fn(&str) -> Option<std::ffi::OsString>) -> (PathBuf, PathBuf) {
    let target = var("CARGO_TARGET_DIR")
        .filter(|v| !v.is_empty())
        .or_else(|| var("CARGO_BUILD_TARGET_DIR").filter(|v| !v.is_empty()))
        .map(PathBuf::from)
        .map(|t| match std::env::current_dir() {
            Ok(here) if t.is_relative() => here.join(t),
            _ => t,
        })
        .unwrap_or_else(|| root.join("target"));
    (target.join("hygiene-gate"), target.join("hygiene-gate-build"))
}

/// The fixture pairs over the tree at `root`, built with `cargo` in the
/// environment `var` reads, under [`fixture_dirs`].
fn run_pairs(
    root: &Path,
    cargo: &Path,
    var: &dyn Fn(&str) -> Option<std::ffi::OsString>,
    findings: &mut Vec<String>,
) -> String {
    // The build directory is kept between runs: the fixtures depend on the
    // store, and rebuilding it from nothing on every run would make the gate
    // slow enough to be skipped.
    let (dir, build_dir) = fixture_dirs(root, var);
    let src = dir.join("src");
    if fs::create_dir_all(&src).is_err() {
        findings.push("could not create the fixture directory — the gate did not run".into());
        return "fixtures did not run".into();
    }
    let manifest = format!(
        "[package]\nname = \"hygiene-gate\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n\
         [dependencies]\nengram-key = {{ path = {:?} }}\nengram-crypto = {{ path = {:?} }}\n\
         engram-store = {{ path = {:?} }}\nengram-keystore = {{ path = {:?} }}\n\
         engram-authz = {{ path = {:?} }}\nengram-graph = {{ path = {:?} }}\n\n[workspace]\n",
        root.join("crates").join("engram-key"),
        root.join("crates").join("engram-crypto"),
        root.join("crates").join("engram-store"),
        root.join("crates").join("engram-keystore"),
        root.join("crates").join("engram-authz"),
        root.join("crates").join("engram-graph"),
    );
    let _ = fs::write(dir.join("Cargo.toml"), manifest);

    if let Err(why) = fixture_build(&dir, &build_dir, cargo, var) {
        findings.push(format!("the fixture pairs did not run: {why}"));
        let _ = fs::remove_dir_all(&dir);
        return "fixtures did not run".into();
    }
    let build = |source: &str| -> (bool, String) {
        let _ = fs::write(src.join("main.rs"), source);
        let mut cmd = match fixture_build(&dir, &build_dir, cargo, var) {
            Ok(cmd) => cmd,
            Err(why) => return (false, why),
        };
        match cmd.output() {
            Ok(o) => (
                o.status.success(),
                String::from_utf8_lossy(&o.stderr).to_string(),
            ),
            Err(e) => (false, e.to_string()),
        }
    };
    let first_error = |err: &str| {
        err.lines()
            .find(|l| l.contains("error"))
            .unwrap_or("(no error line)")
            .to_string()
    };

    let (mut refused, mut legit) = (0usize, 0usize);
    let violations: usize = PAIRS.iter().map(|p| p.violations.len()).sum();
    for pair in PAIRS {
        for (i, v) in pair.violations.iter().enumerate() {
            let (built, err) = build(v);
            if built {
                findings.push(format!(
                    "THE RULE IS OFF: violation {} of \"{}\" BUILT.",
                    i + 1,
                    pair.rule
                ));
            } else if !pair.because.iter().any(|m| err.contains(m)) {
                findings.push(format!(
                    "violation {} of \"{}\" failed to build, but not visibly because of the rule \
                     — its errors mention none of {:?}, so this gate cannot claim the rule \
                     stopped it. First error: {}",
                    i + 1,
                    pair.rule,
                    pair.because,
                    first_error(&err),
                ));
            } else {
                refused += 1;
            }
        }
        let (built, err) = build(pair.legitimate);
        if built {
            legit += 1;
        } else {
            findings.push(format!(
                "the LEGITIMATE fixture of \"{}\" does not build, so its violations prove \
                 nothing: {}",
                pair.rule,
                first_error(&err),
            ));
        }
    }
    let _ = fs::remove_dir_all(&dir);
    format!(
        "{} fixture pairs: {refused} of {violations} violations refused for the rule's reason \
         (must be all), {legit} of {} legitimate builds OK (must be all)",
        PAIRS.len(),
        PAIRS.len(),
    )
}

// ─── The fences: what only a harness or a test may build with ───────────────

/// A feature that puts into a build something no serving build may hold, and
/// the one item it gates. Only the crate that declares it and `engram-sim` —
/// a harness, never served — may enable it outside a `[dev-dependencies]`
/// table, and only they may name the item outside a test; for a
/// [measurement switch](MEASUREMENT_SWITCHES), `engram-bench` may as well.
struct Fence {
    feature: &'static str,
    /// The crate whose `[features]` table declares it.
    declared_by: &'static str,
    /// The item it gates, as source names it.
    item: &'static str,
    /// Where the item is defined, and how its definition begins. Its fixture
    /// pair's violation fails with the item's name whether the item is
    /// gated, renamed or gone, so the fence proves it is there, behind the
    /// feature — or that failure would certify a gate nobody kept.
    defined_in: &'static str,
    definition: &'static str,
    /// What a serving build would hold if the fence were down.
    what: &'static str,
}

const FENCES: &[Fence] = &[
    Fence {
        feature: "deterministic-keys",
        declared_by: "engram-crypto",
        item: "DeterministicKeyRng",
        defined_in: "crates/engram-crypto/src/lib.rs",
        definition: "pub struct DeterministicKeyRng",
        what: "the seeded key generator",
    },
    // Remediation plan NEW-2: the fault the key view exists to refuse, made
    // on purpose, for the misroute suite and the simulation.
    Fence {
        feature: "misroute-for-test",
        declared_by: "engram-graph",
        item: "misroute_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn misroute_for_test(",
        what: "the hook that points a graph's rows at another namespace's",
    },
    // The review of #29: the race hooks the statistics and retrieval tests
    // run between a build and its keeping, where an ENCRYPT or a DROP INDEX
    // lands in production.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_stats_built_hook_for_test",
        defined_in: "crates/engram-graph/src/statistics.rs",
        definition: "pub fn set_stats_built_hook_for_test(",
        what: "the hook that runs a caller's code between a property sketch's build and its keeping",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_warm_by_label_for_test",
        defined_in: "crates/engram-graph/src/warm_ranges.rs",
        definition: "pub fn set_warm_by_label_for_test(",
        what: "the switch that has a start build its range indexes one after another, which a test compares with",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_counts_read_hook_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn set_counts_read_hook_for_test(",
        what: "the hook that runs a caller's code between a count store's read from the structures and its install",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_composite_held_hook_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn set_composite_held_hook_for_test(",
        what: "the hook that runs a caller's code once a statement has first held a composite",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "count_store_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn count_store_for_test(",
        what: "the count store as it is installed, never building one",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "counts_walked_and_from_structures_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn counts_walked_and_from_structures_for_test(",
        what: "the counts by a walk of the store and as the structures would give them, installing neither",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "statement_end_for_test",
        defined_in: "crates/engram-graph/src/stmt_memory.rs",
        definition: "pub fn statement_end_for_test<T>(",
        what: "the engine's own statement end, run on an answer a test hands it",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_persist_race_hook_for_test",
        defined_in: "crates/engram-graph/src/vector_index.rs",
        definition: "pub fn set_persist_race_hook_for_test(",
        what: "the hook that runs a caller's code inside a retrieval or range-index persist, between its check and its write",
    },
    // The R3 review of NEW-7: where an ENCRYPT lands in a term, trigram or
    // range index's build or a property column's keeping, between its look
    // and its slot or lock.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_index_build_race_hook_for_test",
        defined_in: "crates/engram-graph/src/columns.rs",
        definition: "pub fn set_index_build_race_hook_for_test(",
        what: "the hook that runs a caller's code inside a term, trigram or range index's build or a property column's keeping, between its look at its properties and its slot or lock",
    },
    // The review of the follow-up L-1329: where an ENCRYPT, or another
    // session's mutate under the same key, lands between an algorithm's
    // result and its publish to the cache.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_algo_publish_race_hook_for_test",
        defined_in: "crates/engram-graph/src/algo/proc.rs",
        definition: "pub fn set_algo_publish_race_hook_for_test(",
        what: "the hook that runs a caller's code inside an algorithm's mutate, between its result and its publish to the cache",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_kept_result_hook_for_test",
        defined_in: "crates/engram-graph/src/algo/kept.rs",
        definition: "pub fn set_kept_result_hook_for_test(",
        what: "the hook that runs a caller's code at each step of writing an algorithm's kept result",
    },
    // Remediation plan M39, from NEW-5: the race hooks a range-index
    // sidecar's tests run between its tail and set checks, where a seal
    // lands, and immediately before its write.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_range_sidecar_race_hook_for_test",
        defined_in: "crates/engram-graph/src/vector_index.rs",
        definition: "pub fn set_range_sidecar_race_hook_for_test(",
        what: "the hook that runs a caller's code between a range-index sidecar's checks, between its checks and its write, or inside an older set's adoption, after its walk and after its publish",
    },
    // The oracles package's review: the race hook its test runs inside a
    // DROP INDEX, between the check its scope makes and its delete, where
    // another session's drop and declaration of the name lands.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_drop_index_race_hook_for_test",
        defined_in: "crates/engram-graph/src/schema.rs",
        definition: "pub fn set_drop_index_race_hook_for_test(",
        what: "the hook that runs a caller's code inside a DROP INDEX, between its check of the definition and its delete",
    },
    // Ledger L-2428: the seam that has every site of a statement's memos
    // asked at one address, what memory reuse does to a key by address made
    // certain; the registry's count of its sites; and a morsel worker's part
    // of a run run on the test's own thread, as a pool's thread outlives the
    // runs it helps.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "with_one_site_address_for_test",
        defined_in: "crates/engram-graph/src/site.rs",
        definition: "pub fn with_one_site_address_for_test<",
        what: "the seam that has every site of a statement's memos asked at one address",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "sites_held_for_test",
        defined_in: "crates/engram-graph/src/site.rs",
        definition: "pub fn sites_held_for_test(",
        what: "the count of the sites a thread's registry holds",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "run_as_a_helper_for_test",
        defined_in: "crates/engram-graph/src/interp.rs",
        definition: "pub fn run_as_a_helper_for_test(",
        what: "the seam that runs a morsel worker's part of a run on the calling thread, its own statement closed",
    },
    // Ledger L-2534: a metered statement whose one place holds what a test
    // tells it, so the bound on what a statement's sizings take from the
    // block cache is tested at hundreds of megabytes in under a second.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "with_statement_charge_for_test",
        defined_in: "crates/engram-graph/src/stmt_memory.rs",
        definition: "pub fn with_statement_charge_for_test<R>(",
        what: "the seam that runs a metered statement whose one place holds the bytes a test gives it",
    },
    // Ledger L-2534's second review: where a stop, or another statement's
    // sizing, lands between two of a sizing's cuts.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_cut_step_hook_for_test",
        defined_in: "crates/engram-graph/src/stmt_memory.rs",
        definition: "pub fn set_cut_step_hook_for_test(",
        what: "the hook that runs a caller's code after each further cut a sizing makes of the block cache",
    },
    // The bookmark tests stand a reader inside a commit, between its rows
    // becoming visible and its graph noting it, where a reader on another
    // worker lands in production.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_commit_window_hook_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn set_commit_window_hook_for_test(",
        what: "the hook that runs a caller's code inside every commit, between its rows becoming visible and its graph noting it",
    },
    // Ledger L-2545: the column tests fold a later commit's note while an
    // earlier commit, held in its window, still publishes, where no fold of
    // a serving build takes notes, so that the earlier commit's notes arrive
    // stamped below the folded stamp and are read again.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "fold_prop_column_past_publishers_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn fold_prop_column_past_publishers_for_test(",
        what: "the fold of a cached property column's notes taken while a commit of its graph still publishes",
    },
    // Ledger L-2152: the adoption tests stand another build of the graph
    // inside a range index's catch-up, between the room it let undeclared
    // indexes go for and its hold on that room, where a seek on another
    // worker lands in production.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_made_room_hook_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn set_made_room_hook_for_test(",
        what: "the hook that runs a caller's code inside a range index adoption's catch-up, between its let-go and its hold on the room it made",
    },
    // Ledger L-2182: the direct-write tests commit another writer's
    // transaction inside a change to one entity, between its read of the
    // record and its write back, where a commit on another worker lands in
    // production.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_write_back_hook_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn set_write_back_hook_for_test(",
        what: "the hook that runs a caller's code inside a change to one entity, between its read of the record and its first write",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_node_read_hook_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn set_node_read_hook_for_test(",
        what: "the hook that runs a caller's code before each read of a node's record by its id",
    },
    // Ledger L-2502: the tests of a seek's rows read from the cached columns
    // commit a writer and let go of columns between the seek and the take, and
    // between the take and the restriction to the sought ids.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_sought_columns_hook_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn set_sought_columns_hook_for_test(",
        what: "the hook that runs a caller's code where a seek's rows stand on their way to being read from the cached columns",
    },
    // The NEW-7 review: the column-encryption tests stand an administrator's
    // change inside a rewrite of an encrypted property's values, before its
    // next batch, and inside a declaration of an index or a constraint,
    // between its look for an encrypted property and its write.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_column_rewrite_hook_for_test",
        defined_in: "crates/engram-graph/src/columns.rs",
        definition: "pub fn set_column_rewrite_hook_for_test(",
        what: "the hook that runs a caller's code inside a rewrite of an encrypted property's values, before its next batch",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_schema_declare_hook_for_test",
        defined_in: "crates/engram-graph/src/schema.rs",
        definition: "pub fn set_schema_declare_hook_for_test(",
        what: "the hook that runs a caller's code inside a declaration of an index or a constraint, between its look \
               for an encrypted property and its write, with the schema fence held",
    },
    // The simulation's MERGE race: another writer's commit, stood between a
    // MERGE's empty match and its create, which the sweep cannot race real
    // threads into and stay deterministic.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_merge_race_hook_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn set_merge_race_hook_for_test(",
        what: "the hook that runs a caller's code inside a MERGE, between its empty match and its create",
    },
    // Ledger L-1521: the hooks the engine's own tests and the server's
    // maintenance tests run inside a commit, a refresh pass and a range-index
    // catch-up, and the two the change feed's and a constraint build's tests
    // run inside a read of the log and an online build.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_commit_record_hook_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn set_commit_record_hook_for_test(",
        what: "the hook that runs a caller's code inside a commit, after its rows are visible and before its \
               change-log entries are recorded, with its write fence held",
    },
    // Ledger L-2373: the hook the engine's own tests run inside an owned
    // transaction's commit, between its predicates' build and their test
    // under the store's latch, where a name read with no token can be minted.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_predicates_built_hook_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn set_predicates_built_hook_for_test(",
        what: "the hook that runs a caller's code inside an owned transaction's commit, after its predicates are \
               built and before they are tested under the store's latch",
    },
    // Ledger L-2522: the switches the engine's own tests set to pin what a
    // read's validation refuses, and to reach the restrictions' cap without
    // filling it.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_version_from_read_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn set_version_from_read_for_test(",
        what: "the switch that validates every read from the transaction's snapshot rather than from the version it \
               read, for a test that pins what that validation refuses",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_restrictions_held_one_by_one_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn set_restrictions_held_one_by_one_for_test(",
        what: "the seam that lowers how many restrictions a transaction holds before it holds them by the print of their values",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_restrictions_cap_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn set_restrictions_cap_for_test(",
        what: "the cap on a transaction's restrictions, lowered so a test's clause holds its start's labels whole \
               past it without registering ten thousand restrictions first",
    },
    // Ledger L-2635: the cap on the ranges between a sought node and a bound
    // one, lowered so a test reaches it with a few rows.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_sought_pairs_cap_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn set_sought_pairs_cap_for_test(",
        what: "the cap on a transaction's ranges between a sought node and a bound one, lowered so a test's rows \
               are recorded wide past it without probing ten thousand pairs first",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_refresh_hook_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn set_refresh_hook_for_test(",
        what: "the hook that runs a caller's code as every refresh pass over a graph begins and ends",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_range_catch_up_hook_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn set_range_catch_up_hook_for_test(",
        what: "the hook that runs a caller's code inside a range-index catch-up, between taking its delta and \
               reading it",
    },
    // Ledger L-2305: the hook the engine's tests run inside a whole-label
    // column gather, where another session's commit lands while the label is
    // read.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_column_gather_hook_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn set_column_gather_hook_for_test(",
        what: "the hook that runs a caller's code inside a whole-label column gather, before its first read or \
               before a column is kept",
    },
    // Ledger L-1520: the hook the engine's tests run inside a term, trigram,
    // vector or sparse index's catch-up, where a writer records between the
    // catch-up's look at a log and its stamp.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_catch_up_section_hook_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn set_catch_up_section_hook_for_test(",
        what: "the hook that runs a caller's code inside a term, trigram, vector or sparse index's catch-up, between its \
               first look at a change log and its stamp",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_cdc_chunk_hook_for_test",
        defined_in: "crates/engram-graph/src/cdc.rs",
        definition: "pub fn set_cdc_chunk_hook_for_test(",
        what: "the hook that runs a caller's code inside a change-feed read, between two chunks of the log",
    },
    // Ledger L-1682's review: the hook the server's tests run inside a count
    // of an encrypted property's values, between two parts of the column it
    // reads, where a stop of the database lands on a large graph.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_column_part_hook_for_test",
        defined_in: "crates/engram-graph/src/columns.rs",
        definition: "pub fn set_column_part_hook_for_test(",
        what: "the hook that runs a caller's code inside a column read, between two parts of the id space",
    },
    // Ledger L-1972: where a second statement's index build is asked for
    // while a first holds its reservation against the memory ceiling.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_build_reserved_hook_for_test",
        defined_in: "crates/engram-graph/src/build_budget.rs",
        definition: "pub fn set_build_reserved_hook_for_test(",
        what: "the hook that runs a caller's code inside a range or composite index's build, once its bytes are reserved against the memory ceiling",
    },
    // Ledger L-2565: where a commit that was visible as a label's index build
    // began records what it changed, the members read and nothing published.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_build_members_read_hook_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn set_build_members_read_hook_for_test(",
        what: "the hook that runs a caller's code inside the build of a label's index, once the label's members are read and before the index is published",
    },
    // Ledger L-2012: where a statement takes an undeclared index the memory
    // reclaim picked, before the reclaim lets go of it; and ledger L-2055:
    // the index a test holds as a statement holds one, built if it fits.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_reclaim_picked_hook_for_test",
        defined_in: "crates/engram-graph/src/reclaim.rs",
        definition: "pub fn set_reclaim_picked_hook_for_test(",
        what: "the hook that runs a caller's code inside a memory reclaim step, between its pick of a graph's undeclared indexes and their let-go",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "range_index_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn range_index_for_test(",
        what: "a range index taken as a seek takes it, built if it fits and held as a statement holds one",
    },
    // Ledger L-2523: a typed adjacency table let go of as a warm lets go of
    // one it cannot bring current, its rows then served from the untyped
    // table, without the write burst that refuses its repair.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "let_go_of_adj_table_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn let_go_of_adj_table_for_test(",
        what: "a published adjacency table let go of on a caller's word, as a warm lets go of one it cannot bring current",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_adj_asks_cap_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn set_adj_asks_cap_for_test(",
        what: "the cap on typed adjacency tables served from the untyped table and asked of the build thread, lowered",
    },
    // Ledger L-1899's re-review: the hook the engine's tests run inside a
    // statement's read, between its look at whether a property is withheld
    // and its read of the store, where an ENCRYPT and its sealed rows land;
    // and the bound a test holds a change-feed read past its look back to,
    // so it reaches the bound without a million writes (ledger L-1864's).
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_statement_read_race_hook_for_test",
        defined_in: "crates/engram-graph/src/columns.rs",
        definition: "pub fn set_statement_read_race_hook_for_test(",
        what: "the hook that runs a caller's code inside a statement's read, between its look at whether a property \
               is withheld and its read of the store",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_cdc_whole_log_scan_for_test",
        defined_in: "crates/engram-graph/src/cdc.rs",
        definition: "pub fn set_cdc_whole_log_scan_for_test(",
        what: "the setting that holds a change-feed read past its look back to fewer entries than it reads in a \
               build that serves",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_constraint_build_hook_for_test",
        defined_in: "crates/engram-graph/src/schema.rs",
        definition: "pub fn set_constraint_build_hook_for_test(",
        what: "the hook that runs a caller's code inside a constraint's online build, after its declaration \
               commits and before its first batch",
    },
    // Ledger L-2112: where a stop arrives once a walk of a constraint's
    // population is under way, its ids listed and no record read yet.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_population_walk_hook_for_test",
        defined_in: "crates/engram-graph/src/schema.rs",
        definition: "pub fn set_population_walk_hook_for_test(",
        what: "the hook that runs a caller's code at the start of a walk of a constraint's population, once its \
               ids are listed and before its first record is read",
    },
    // Ledger L-2115's review: where a statement's stop arrives between a
    // constraint build's batches, once its first has committed.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_constraint_batch_hook_for_test",
        defined_in: "crates/engram-graph/src/schema.rs",
        definition: "pub fn set_constraint_batch_hook_for_test(",
        what: "the hook that runs a caller's code between a constraint build's batches, after each commits and \
               before the build reads its statement's stop",
    },
    // Ledger L-2029's re-review: where the maintenance's retry lands between
    // a failed build's note of its constraint left building and its
    // declaration's release of the name's claim.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_constraint_left_building_hook_for_test",
        defined_in: "crates/engram-graph/src/schema.rs",
        definition: "pub fn set_constraint_left_building_hook_for_test(",
        what: "the hook that runs a caller's code inside a failed constraint build whose drop was refused, once \
               it has noted the constraint left building and before its declaration lets go of the name's claim",
    },
    // Ledger L-1950's re-review: where another administrator's declaration
    // lands inside the step that declares a constraint built, so the step
    // conflicts past its re-runs and the build drops what it declared; and
    // where a second change-feed read lands between two steps of a first's
    // catch-up of its graph's index of its log (ledger L-1923's re-review).
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_constraint_online_hook_for_test",
        defined_in: "crates/engram-graph/src/schema.rs",
        definition: "pub fn set_constraint_online_hook_for_test(",
        what: "the hook that runs a caller's code inside the step that declares a constraint built, once it has \
               written and before it commits",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_feed_keys_step_hook_for_test",
        defined_in: "crates/engram-graph/src/cdc.rs",
        definition: "pub fn set_feed_keys_step_hook_for_test(",
        what: "the hook that runs a caller's code between two steps of a catch-up of a graph's index of its log \
               by key",
    },
    // Ledger L-2033: the turn hook and the step recorder a test of the
    // turns at a graph's index of its log orders two reads by, and the count
    // of the reads waiting it waits on.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_feed_keys_turn_hook_for_test",
        defined_in: "crates/engram-graph/src/cdc.rs",
        definition: "pub fn set_feed_keys_turn_hook_for_test(",
        what: "the hook that runs a caller's code inside a read's turn at a graph's index of its log by key",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_feed_keys_step_recorder_for_test",
        defined_in: "crates/engram-graph/src/cdc.rs",
        definition: "pub fn set_feed_keys_step_recorder_for_test(",
        what: "the hook that runs a caller's code at the end of each step of a catch-up of a graph's index of its \
               log by key, its turn held",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "feed_keys_reads_waiting_for_test",
        defined_in: "crates/engram-graph/src/cdc.rs",
        definition: "pub fn feed_keys_reads_waiting_for_test(",
        what: "the count of the reads waiting for a turn at a graph's index of its log by key",
    },
    // Ledger L-1913's review: a start that cannot take a derived sidecar it
    // refused as ahead of its store out of the way does not serve, which a
    // test shows by having the disk refuse the removal and the rename aside.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_refused_sidecar_set_aside_hook_for_test",
        defined_in: "crates/engram-graph/src/derived_sidecar.rs",
        definition: "pub fn set_refused_sidecar_set_aside_hook_for_test(",
        what: "the hook that fails the removal or the rename aside of a derived sidecar a start refused as \
               ahead of its store",
    },
    // Ledger L-1218: the server's boot and the library's open are tested to
    // refuse a measurement build by a switch the test says the build holds.
    // It only adds a switch to the list they refuse by, but it is a test's
    // say over what a build reports itself to be, which nothing that serves
    // has.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "pretend_measurement_switch_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn pretend_measurement_switch_for_test(",
        what: "the seam that has a build report a measurement switch it was not compiled with",
    },
    // Ledger L-700: two refusals no path reaches, made on purpose so the
    // simulation holds their answers — a point-in-time view that cannot be
    // taken again, and a sealed value at a key too short to name a realm.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "with_view_refresh_refused_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn with_view_refresh_refused_for_test",
        what: "the fault that refuses every point-in-time view taken again inside a closure",
    },
    // Ledger L-1674: test's items that run no caller's code, and still are
    // no report: one changes how the maintenance fold works, four build a
    // range index over any property, declared or not, which no statement
    // would; and the differential's control, which turns a compaction's
    // emitted bases off (ledger L-1723).
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "cut_range_fold_steps_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn cut_range_fold_steps_for_test(",
        what: "the lever that cuts how many entries a maintenance fold step takes",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "ensure_range_index_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn ensure_range_index_for_test(",
        what: "a range index built over any property, declared or not",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "range_index_len_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn range_index_len_for_test(",
        what: "a range index built over any property, declared or not, to count its entries",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "range_index_probe_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn range_index_probe_for_test(",
        what: "a range index built over any property, declared or not, to probe it",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "range_index_rows_and_a_build_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn range_index_rows_and_a_build_for_test(",
        what: "a range index built over any property, declared or not, and a second built from the store",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "range_index_values_left_out_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn range_index_values_left_out_for_test(",
        what: "a range index built over any property, declared or not, to ask what it left out",
    },
    // Reviewed as a report, it makes a pattern's expand: it repairs a stale
    // adjacency table from the logs and republishes it, rebuilds one it
    // cannot repair, and builds a missing one once the table is admitted
    // (ledger L-1674's review).
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "edges_to_peer_slim_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn edges_to_peer_slim_for_test(",
        what: "a pattern's expand between two nodes, which repairs, rebuilds and publishes adjacency tables",
    },
    // Gated already, and held by no fence until the scan read every test's
    // item (ledger L-1674): nothing checked that its gate stayed.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "index_snapshots_over_for_test",
        defined_in: "crates/engram-graph/src/columns.rs",
        definition: "pub fn index_snapshots_over_for_test(",
        what: "the count of index slots over a property that hold a snapshot",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_compaction_csr_for_test",
        defined_in: "crates/engram-graph/src/lib.rs",
        definition: "pub fn set_compaction_csr_for_test(",
        what: "the switch that turns a compaction's emitted adjacency and membership bases off",
    },
    Fence {
        feature: "fault-hooks-for-test",
        declared_by: "engram-store",
        item: "with_keys_presented_short_for_test",
        defined_in: "crates/engram-store/src/at_rest.rs",
        definition: "pub fn with_keys_presented_short_for_test",
        what: "the fault that presents every sealed value a closure opens at a key too short to name a realm",
    },
    // Ledger L-1976: the seam that names a block cache's floor, so the memory
    // reclaim's test lowers a cache of a few megabytes.
    Fence {
        feature: "fault-hooks-for-test",
        declared_by: "engram-store",
        item: "set_floor_bytes_for_test",
        defined_in: "crates/engram-store/src/paged.rs",
        definition: "pub fn set_floor_bytes_for_test(",
        what: "the seam that lowers a block cache's floor under its rule's",
    },
    // Ledger L-2534's second review: the timing kit's one-shard cache.
    Fence {
        feature: "fault-hooks-for-test",
        declared_by: "engram-store",
        item: "with_shards_for_test",
        defined_in: "crates/engram-store/src/paged.rs",
        definition: "pub fn with_shards_for_test(",
        what: "a block cache of a shard count a caller names, which a serving build's caches never take",
    },
    // Ledger L-2576: the admission bench's block read once.
    Fence {
        feature: "fault-hooks-for-test",
        declared_by: "engram-store",
        item: "admit_once_for_test",
        defined_in: "crates/engram-store/src/paged.rs",
        definition: "pub fn admit_once_for_test(",
        what: "the seam that admits a block a cache counts at the size it is told, once, unread",
    },
    // Ledger L-2576's remedy: the scan bench's point read.
    Fence {
        feature: "fault-hooks-for-test",
        declared_by: "engram-store",
        item: "read_a_block_for_bench_for_test",
        defined_in: "crates/engram-store/src/paged.rs",
        definition: "pub fn read_a_block_for_bench_for_test(",
        what: "a point read of the block cache that faults a missed block in at the size it is told",
    },
    // Ledger L-2534's third review: a test's admissions between a lowering's
    // store of its target and its loop over the shards, where a reader's
    // admission evicts a shard down for the lowering.
    Fence {
        feature: "fault-hooks-for-test",
        declared_by: "engram-store",
        item: "set_after_target_stored_hook_for_test",
        defined_in: "crates/engram-store/src/paged.rs",
        definition: "pub fn set_after_target_stored_hook_for_test(",
        what: "a hook every lowering of the block cache's target runs between storing it and evicting the shards",
    },
    // Ledger L-2534: the seam that admits a block a cache counts at the size
    // it is told, so the tests of what a statement's sizing takes from the
    // cache stand a cache of hundreds of megabytes with no real blocks.
    Fence {
        feature: "fault-hooks-for-test",
        declared_by: "engram-store",
        item: "admit_for_test",
        defined_in: "crates/engram-store/src/paged.rs",
        definition: "pub fn admit_for_test(",
        what: "the seam that admits a block a cache counts at the size it is told",
    },
    // Ledger L-2198: a served server's hold on a reply for the audit record
    // it follows, lengthened for a harness whose disk a loaded suite keeps
    // busy.
    // Ledger L-2195: the attempts a statement's paths are found by, as their
    // kinds' counters, for the test that holds each lane's counted kind to
    // them.
    // Ledger L-2195: the recogniser that may claim a statement, for the test
    // that holds each recogniser's claimed counter to it.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "may_claim_for_test",
        defined_in: "crates/engram-graph/src/interp.rs",
        definition: "pub fn may_claim_for_test(",
        what: "the hook that names the recogniser that may claim a statement",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "anchor_attempts_for_test",
        defined_in: "crates/engram-graph/src/interp.rs",
        definition: "pub fn anchor_attempts_for_test(",
        what: "the hook that lists the attempts a statement's paths are found by",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_audit_hold_wait_for_test",
        defined_in: "crates/engram-graph/src/interp.rs",
        definition: "pub fn set_audit_hold_wait_for_test(",
        what: "the seam that lengthens a served server's hold on a reply for the audit record it follows",
    },
    // Ledger L-2077: the memory reclaim's restore of the block cache,
    // hastened past its hysteresis for the test whose claim is where the
    // restore ends.
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "set_restore_pace_for_test",
        defined_in: "crates/engram-graph/src/interp.rs",
        definition: "pub fn set_restore_pace_for_test(",
        what: "the seam that hastens the memory reclaim's restore of the block cache past its hysteresis",
    },
    // Ledger L-1976's second review: the seam that gives a store the index
    // copies 10,000 tenants' sidecars would, so the memory reclaim's take is
    // timed against a store at that scale.
    Fence {
        feature: "fault-hooks-for-test",
        declared_by: "engram-store",
        item: "load_persisted_indexes_for_test",
        defined_in: "crates/engram-store/src/lib.rs",
        definition: "pub fn load_persisted_indexes_for_test(",
        what: "the seam that gives a store persisted range indexes no file vouched for",
    },
    // Ledger L-2128: the seam that reads a volume's free space in place of
    // the volume, so a test of a paged compaction's room guard over a server
    // declines one without filling a real volume.
    Fence {
        feature: "fault-hooks-for-test",
        declared_by: "engram-store",
        item: "set_volume_free_space_for_test",
        defined_in: "crates/engram-store/src/compact_paged.rs",
        definition: "pub fn set_volume_free_space_for_test(",
        what: "the seam that reads a volume's free space in place of the volume, for a paged compaction's room guard",
    },
    // Ledger L-2032: the seam that holds a store's log latch while a test's
    // closure runs, so a test proves a share step does not wait on it.
    Fence {
        feature: "fault-hooks-for-test",
        declared_by: "engram-store",
        item: "with_log_latch_held_for_test",
        defined_in: "crates/engram-store/src/lib.rs",
        definition: "pub fn with_log_latch_held_for_test<",
        what: "the seam that holds a store's log latch from outside the store",
    },
    // Ledger L-2522: the seams that lower the point reads one commit's
    // validation makes of rows deleted under its range reads, and raise the
    // retired floor above a range's read point, so a test reaches the
    // commit's refusals past the cap and beneath the floor.
    Fence {
        feature: "fault-hooks-for-test",
        declared_by: "engram-store",
        item: "set_range_delete_point_reads_cap_for_test",
        defined_in: "crates/engram-store/src/lib.rs",
        definition: "pub fn set_range_delete_point_reads_cap_for_test(",
        what: "the seam that lowers the point reads a commit's validation makes of deleted rows before it refuses",
    },
    // Ledger L-2717: where a test seals the tail inside a label's gather.
    Fence {
        feature: "fault-hooks-for-test",
        declared_by: "engram-store",
        item: "set_gather_hook_for_test",
        defined_in: "crates/engram-store/src/lib.rs",
        definition: "pub fn set_gather_hook_for_test(",
        what: "the hook that runs a caller's code before each key of a run of point reads",
    },
    Fence {
        feature: "fault-hooks-for-test",
        declared_by: "engram-store",
        item: "raise_view_floor_for_test",
        defined_in: "crates/engram-store/src/lib.rs",
        definition: "pub fn raise_view_floor_for_test(",
        what: "the seam that raises a store's retired floor with no compaction retiring a version",
    },
    // Remediation plan L6: in a serving build only the key ring makes a
    // sealer, so "sealed" certifies "sealed by the key ring".
    Fence {
        feature: "sealers-for-test",
        declared_by: "engram-crypto",
        item: "Sealer::new(",
        defined_in: "crates/engram-crypto/src/lib.rs",
        definition: "pub fn new(dek: Dek, stream: StreamId)",
        what: "a sealer over any key, minting sealed bytes the key ring never vouched for",
    },
    Fence {
        feature: "sealers-for-test",
        declared_by: "engram-crypto",
        item: "Sealer::shared(",
        defined_in: "crates/engram-crypto/src/lib.rs",
        definition: "pub fn shared(dek: std::sync::Arc<Dek>, stream: StreamId)",
        what: "a sealer over any shared key, minting sealed bytes the key ring never vouched for",
    },
    Fence {
        feature: "sealers-for-test",
        declared_by: "engram-crypto",
        item: "derive_dek",
        defined_in: "crates/engram-crypto/src/lib.rs",
        definition: "pub fn derive_dek(",
        what: "a key derived from a master, which no rotation moves and no shred destroys",
    },
    // L-2613: a sealer whose counter starts where its caller says, for a
    // test of a build counting from 0 beside one whose start is drawn.
    Fence {
        feature: "sealers-for-test",
        declared_by: "engram-crypto",
        item: "Sealer::starting_at(",
        defined_in: "crates/engram-crypto/src/lib.rs",
        definition: "pub fn starting_at(dek: Dek, stream: StreamId, start: u64)",
        what: "a sealer over any key whose counter starts where its caller says, minting sealed bytes the key ring never vouched for",
    },
    // The security milestone's P12: the Bolt floor prices a sealed bookmark
    // against none in one binary, and the switch that withholds them changes
    // what every secured session in its process is sent.
    Fence {
        feature: "measurement-switches",
        declared_by: "engram-bolt",
        item: "withhold_bookmarks_for_measurement",
        defined_in: "crates/engram-bolt/src/server.rs",
        definition: "pub fn withhold_bookmarks_for_measurement(",
        what: "the switch that withholds every secured session's bookmarks",
    },
    // Ledger L-1731: the seam the availability gate's canaries put a stall
    // confined to one realm in. It does nothing as built, but a session's
    // every statement and logon passes it.
    Fence {
        feature: "stall-seam-for-test",
        declared_by: "engram-bolt",
        item: "stall_seam_for_test",
        defined_in: "crates/engram-bolt/src/server.rs",
        definition: "fn stall_seam_for_test(",
        what: "the seam every session's statements and logons pass, where a canary stalls one realm",
    },
    // A test's alone, no harness's ([`TESTS_ALONE`]).
    Fence {
        feature: "databases-for-test",
        declared_by: "engram-bolt",
        item: "serve_databases_for_test",
        defined_in: "crates/engram-bolt/src/server/databases.rs",
        definition: "pub fn serve_databases_for_test(",
        what: "what turns a namespace's databases on, whether every portion of them is there or not",
    },
    Fence {
        feature: "race-hooks-for-test",
        declared_by: "engram-graph",
        item: "always_walk_for_the_first_rows_for_test",
        defined_in: "crates/engram-graph/src/pipeline/newest_walk.rs",
        definition: "pub fn always_walk_for_the_first_rows_for_test(",
        what: "the walk for a page's first rows taken wherever it can answer, whatever it costs",
    },
];

/// The features no harness builds with: a build of every member, which has
/// each harness's, serves nothing by one of these. A test's
/// [dev-dependencies] alone enable them.
const TESTS_ALONE: &[&str] = &["databases-for-test"];

/// The features that turn a mechanism off so that a same-binary A/B can
/// price it against its absence (`boltfloor --ab`). `engram-bench` measures
/// and never serves, so it may build with these as `engram-sim` may with
/// every fence's feature — and with no other.
const MEASUREMENT_SWITCHES: &[&str] = &["measurement-switches"];

/// The harnesses that may build with `feature`.
fn harnesses(feature: &str) -> &'static [&'static str] {
    if TESTS_ALONE.contains(&feature) {
        return &[];
    }
    if MEASUREMENT_SWITCHES.contains(&feature) {
        &["engram-sim", "engram-bench"]
    } else {
        &["engram-sim"]
    }
}

fn fences(root: &Path, findings: &mut Vec<String>) -> String {
    let mut reports = Vec::new();
    for fence in FENCES {
        reports.push(one_fence(root, fence, findings));
    }
    reports.push(every_hook_is_fenced(root, findings));
    reports.push(served_builds_alone(root, findings));
    reports.join("; ")
}

/// How a hook a test arms is named: a function that runs a caller's code
/// inside the engine's own work — a commit, a declaration, a refresh pass, a
/// catch-up — where production's ordering lands another session's change.
const HOOK_SUFFIX: &str = "_hook_for_test";

/// How every item a test reaches the engine's insides through is named: a
/// hook ([`HOOK_SUFFIX`]), a fault, a lever only a test pulls, or a report of
/// state a test asserts on.
const TEST_ITEM_SUFFIX: &str = "_for_test";

/// The `pub fn …_for_test` items outside a test that only report, reviewed
/// one by one, with what each reads: it reads the state a test asserts on,
/// and changes nothing, builds nothing and runs no caller's code, so it may
/// be in a build that serves (ledger L-1674). Every other test's item is
/// held by a fence. A hook is never a report, and an entry no definition
/// holds where it says is refused, so the list stays true.
const REPORTS_FOR_TEST: &[(&str, &str, &str)] = &[
    ("crates/engram-graph/src/lib.rs", "change_logs_held_for_test", "how many open transactions hold the change logs"),
    ("crates/engram-graph/src/lib.rs", "read_set_len_for_test", "the active transaction's read-set size"),
    (
        "crates/engram-graph/src/lib.rs",
        "columns_usable_for_test",
        "whether the transaction's buffered writes leave a footprint's columns readable, reading no column",
    ),
    ("crates/engram-graph/src/lib.rs", "parallel_min_rows_for_test", "the expand floor's value"),
    ("crates/engram-graph/src/lib.rs", "rel_prefix_for_test", "the key prefix relationship records live under"),
    ("crates/engram-graph/src/lib.rs", "adj_table_parts_for_test", "a published adjacency table taken apart, never building one"),
    ("crates/engram-graph/src/lib.rs", "adj_table_current_for_test", "whether a published adjacency table is current for its epoch, never building one"),
    ("crates/engram-graph/src/lib.rs", "adj_table_partial_for_test", "whether a published adjacency table is one a cut-short repair made, never building one"),
    ("crates/engram-graph/src/lib.rs", "adj_table_current_at_for_test", "whether a reader holding a given epoch takes a published adjacency table as current, never building one"),
    ("crates/engram-graph/src/lib.rs", "members_snapshot_for_test", "a label's published membership snapshot, never building one"),
    ("crates/engram-graph/src/lib.rs", "prop_log_cap_for_test", "the cap in force on a property's change log"),
    ("crates/engram-graph/src/lib.rs", "range_fold_pin_for_test", "whether a maintenance fold is in flight, and its pin"),
    ("crates/engram-graph/src/lib.rs", "prop_log_entries_for_test", "the entries a property's change log holds"),
    ("crates/engram-graph/src/lib.rs", "range_index_overlay_for_test", "a published range index's pending overlay, never building one"),
    ("crates/engram-graph/src/lib.rs", "adjacency_epoch_for_test", "the adjacency epoch a set of types reads"),
    ("crates/engram-graph/src/lib.rs", "labels_cached_for_test", "how many labels the token cache holds"),
    ("crates/engram-graph/src/identity.rs", "identities_cached_for_test", "how many imported identities the resolver cache holds for the graph (ledger L-2362)"),
    ("crates/engram-graph/src/identity.rs", "graph_id_for_test", "the graph's id, which the identity resolver cache keys its entries by"),
    ("crates/engram-graph/src/identity.rs", "identities_cached_of_graph_for_test", "how many imported identities the resolver cache holds for a graph's id, dropped or not"),
    ("crates/engram-store/src/lib.rs", "paged_block_count_for_test", "the paged segments' block count"),
];

/// Every test's item a crate defines is held by a fence where it is defined,
/// and so behind its feature ([`one_fence`]), or is a report reviewed onto
/// [`REPORTS_FOR_TEST`]. A hook in every build is a way to land a step where
/// nothing that serves should, and the fence held only the hooks someone
/// remembered to list: three the library's sync brought (inside a commit
/// before its change-log entries are recorded, around a refresh pass, inside
/// a range-index catch-up) were in every build, held by no fence (ledger
/// L-1521). The scan then read only [`HOOK_SUFFIX`], and a test's item named
/// otherwise was in every build as surely: one cut the maintenance fold's
/// step, four built range indexes no statement had asked for (ledger
/// L-1674). So a `pub fn` whose name ends in [`TEST_ITEM_SUFFIX`], outside a
/// test and outside a harness, is refused by name unless a [`Fence`] holds it
/// in that file or, when it is no hook, the review lists it there.
fn every_hook_is_fenced(root: &Path, findings: &mut Vec<String>) -> String {
    every_test_item_is_fenced_under(root, REPORTS_FOR_TEST, findings)
}

/// [`every_hook_is_fenced`], with `reports` as the reviewed reports.
fn every_test_item_is_fenced_under(
    root: &Path,
    reports: &[(&str, &str, &str)],
    findings: &mut Vec<String>,
) -> String {
    let mut files = Vec::new();
    crate::rust_files(&root.join("crates"), &mut files);
    let harnesses = every_harness();
    let (mut hooks, mut items, mut reviewed) = (0usize, 0usize, BTreeSet::new());
    for f in &files {
        let rel = rel(root, f);
        if rel.contains("/tests/") || rel.contains("/benches/") || rel.contains("/examples/") {
            continue;
        }
        if harnesses.iter().any(|h| rel.starts_with(&format!("crates/{h}/"))) {
            continue;
        }
        let Ok(text) = fs::read_to_string(f) else {
            continue;
        };
        for (n, line) in non_test_lines(&text) {
            let Some(name) = line
                .trim_start()
                .strip_prefix("pub fn ")
                .and_then(|rest| rest.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next())
                .filter(|name| name.ends_with(TEST_ITEM_SUFFIX))
            else {
                continue;
            };
            items += 1;
            if FENCES.iter().any(|fence| fence.item == name && fence.defined_in == rel) {
                hooks += usize::from(name.ends_with(HOOK_SUFFIX));
                continue;
            }
            if name.ends_with(HOOK_SUFFIX) {
                hooks += 1;
                findings.push(format!(
                    "{rel}:{n} defines `{name}`, a hook that runs a caller's code inside the engine, and no \
                     fence holds it there, so nothing holds it out of a build that serves. Define it behind \
                     `#[cfg(any(test, feature = \"race-hooks-for-test\"))]` and add its FENCES entry."
                ));
                continue;
            }
            if reports.iter().any(|(file, item, _)| *file == rel && *item == name) {
                reviewed.insert((rel.clone(), name.to_string()));
                continue;
            }
            findings.push(format!(
                "{rel}:{n} defines `{name}`, a test's item, and no fence holds it there and no review reads \
                 it as a report, so it is in every build that serves. Define it behind \
                 `#[cfg(any(test, feature = \"race-hooks-for-test\"))]` and add its FENCES entry; or, if it \
                 only reads what a test asserts on, add it to REPORTS_FOR_TEST with what it reads."
            ));
        }
    }
    for (file, item, _) in reports {
        if item.ends_with(HOOK_SUFFIX) {
            findings.push(format!(
                "REPORTS_FOR_TEST lists `{item}`, a hook: a hook runs a caller's code, so it is never a \
                 report, and only a fence may hold it"
            ));
        } else if !reviewed.contains(&(file.to_string(), item.to_string())) {
            findings.push(format!(
                "REPORTS_FOR_TEST lists `{item}` in {file}, which no longer defines it there outside a test: \
                 take it off, or point it at where it is defined"
            ));
        }
    }
    if hooks == 0 {
        findings.push(format!(
            "no crate defines a `pub fn …{HOOK_SUFFIX}`: the hooks' shape has changed, and the scan that \
             holds them to their fences checks nothing"
        ));
    }
    format!(
        "{items} test item(s) defined outside a test, {hooks} of them hook(s): each held by a fence where it is \
         defined, but {} report(s) reviewed as reading only",
        reviewed.len()
    )
}

/// The crates whose builds are served or shipped: the server, and the
/// library and the C library a program embeds.
const SERVED_CRATES: &[&str] = &["engram-server", "engram", "engram-capi"];

/// Every harness a fence admits.
fn every_harness() -> BTreeSet<&'static str> {
    FENCES.iter().flat_map(|f| harnesses(f.feature).iter().copied()).collect()
}

/// A workflow's cargo build, run or install that selects a serving crate and
/// a harness together is refused. One cargo invocation builds each crate
/// once, with every feature any crate it builds enables on it, so the
/// serving crate is built with the fenced features the harness enables in its
/// `[dependencies]`: a CI job that built the server beside the bench served a
/// server holding the bookmark switch. The release builds the server alone
/// (`-p engram-server`), and a workflow builds a serving crate the same way,
/// in an invocation of its own. The root manifest is a virtual workspace with
/// no `default-members`, so a build or run that names no package — `cargo
/// build --release --bin engram-server`, the natural way to write a server's
/// build — selects every member, the harnesses among them, as `--workspace`,
/// `--all`, the root's `--manifest-path` and a glob `-p` matching them do. Such
/// a build is refused unless it excludes the harnesses, or is reviewed onto
/// [`EVERY_MEMBER_BUILDS_REVIEWED`] with why nothing it builds is served or
/// shipped. The tests and clippy are no build, run or install: they unify
/// every harness's features too, and no workflow serves or ships what they
/// build.
fn served_builds_alone(root: &Path, findings: &mut Vec<String>) -> String {
    served_builds_alone_under(root, EVERY_MEMBER_BUILDS_REVIEWED, findings)
}

/// The workflow builds reviewed to select every workspace member, harnesses
/// among them: the workflow, the invocation as it writes it, and why nothing
/// it builds is served or shipped. An entry no workflow holds is refused, so
/// the list stays true.
const EVERY_MEMBER_BUILDS_REVIEWED: &[(&str, &str, &str)] = &[(
    ".github/workflows/ci.yml",
    "cargo +${{ steps.msrv.outputs.version }} build --workspace",
    "the MSRV job proves every member builds on the declared minimum Rust, the harnesses among them; it serves \
     nothing, and its build is thrown away with the runner",
)];

/// [`served_builds_alone`], with `reviewed` for the builds reviewed to select
/// every member.
fn served_builds_alone_under(root: &Path, reviewed: &[(&str, &str, &str)], findings: &mut Vec<String>) -> String {
    let harness = every_harness();
    let mut files: Vec<_> = fs::read_dir(root.join(".github/workflows"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "yml" || x == "yaml"))
        .collect();
    files.sort();
    let (mut workflows, mut builds) = (0usize, 0usize);
    let mut reviewed_seen = BTreeSet::new();
    for file in &files {
        let Ok(text) = fs::read_to_string(file) else {
            continue;
        };
        workflows += 1;
        let at = rel(root, file);
        for (line, command) in workflow_commands(&text) {
            for build in cargo_builds(&command) {
                builds += 1;
                // A glob the rule cannot read selects every name, and excludes
                // none: the reading that refuses more, never less.
                let named = |p: &str| {
                    if build.every_member.is_some() {
                        !build.excluded.iter().any(|x| glob_matches(x, p).unwrap_or(false))
                    } else {
                        build.packages.iter().any(|q| glob_matches(q, p).unwrap_or(true))
                    }
                };
                let served: Vec<&str> = SERVED_CRATES.iter().copied().filter(|p| named(p)).collect();
                let beside: Vec<&str> = harness.iter().copied().filter(|p| named(p)).collect();
                if served.is_empty() || beside.is_empty() {
                    continue;
                }
                if let Some(why) = build.every_member {
                    if let Some(n) = reviewed.iter().position(|(f, c, _)| *f == at && *c == build.command) {
                        reviewed_seen.insert(n);
                        continue;
                    }
                    findings.push(format!(
                        "{at}:{line} {why}, so it builds every member of the workspace: {} in one cargo invocation \
                         with the harnesses {}, and {} holds the fenced features {} builds with. Name the package \
                         (`-p engram-server`), as the release builds the server, exclude the harnesses (`{}`), or \
                         review the build onto EVERY_MEMBER_BUILDS_REVIEWED with why nothing it builds is served or \
                         shipped: `{}`.",
                        served.join(", "),
                        beside.join(" and "),
                        served.join(" and "),
                        beside.join(" and "),
                        beside.iter().map(|h| format!("--exclude {h}")).collect::<Vec<_>>().join(" "),
                        build.command,
                    ));
                } else {
                    findings.push(format!(
                        "{at}:{line} builds {} in one cargo invocation with the harness {}: the invocation builds \
                         each crate with every feature any of them enables, so {} holds the fenced features {} \
                         builds with. Build each in an invocation of its own, as the release builds the server.",
                        served.join(" and "),
                        beside.join(" and "),
                        served.join(" and "),
                        beside.join(" and "),
                    ));
                }
            }
        }
    }
    for (n, (file, command, _)) in reviewed.iter().enumerate() {
        if !reviewed_seen.contains(&n) {
            findings.push(format!(
                "{file} holds no `{command}`, which EVERY_MEMBER_BUILDS_REVIEWED lists as reviewed to build every \
                 member: take it off the list, or point it at the build as the workflow writes it now"
            ));
        }
    }
    if workflows > 0 && builds == 0 {
        findings.push(format!(
            "no cargo build, run or install found in {workflows} workflow(s): the rule that a serving crate is \
             built apart from a harness reads nothing, so it proves nothing"
        ));
    }
    format!(
        "{builds} cargo build(s), run(s) or install(s) across {workflows} workflow(s), none of a serving crate beside \
         a harness ({} reviewed to build every member)",
        reviewed_seen.len()
    )
}

/// Every shell command of a workflow, with the line it starts on: a `run: >`
/// block folded into one, and a line continued with `\` joined to the next.
fn workflow_commands(text: &str) -> Vec<(usize, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let indent = |l: &str| l.len() - l.trim_start().len();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let t = lines[i].trim();
        let key = t.strip_prefix("- ").unwrap_or(t);
        if key.strip_prefix("run:").is_some_and(|v| v.trim().starts_with('>')) {
            let mut command = String::new();
            let mut j = i + 1;
            while j < lines.len() && (lines[j].trim().is_empty() || indent(lines[j]) > indent(lines[i])) {
                command.push(' ');
                command.push_str(lines[j].trim());
                j += 1;
            }
            out.push((i + 1, command));
            i = j;
            continue;
        }
        let start = i;
        let mut command = t.to_string();
        while command.ends_with('\\') && i + 1 < lines.len() {
            command.pop();
            i += 1;
            command.push(' ');
            command.push_str(lines[i].trim());
        }
        out.push((start + 1, command));
        i += 1;
    }
    out
}

/// What one cargo build, run or install selects.
#[derive(Debug, Default, PartialEq, Eq)]
struct CargoBuild {
    /// The invocation as the workflow writes it, from `cargo` on, its words
    /// one space apart.
    command: String,
    /// The packages it names: by `-p` or `--package`, a glob among them, or
    /// by a member's `--manifest-path`, or the crate `--path` installs.
    packages: Vec<String>,
    /// How it selects every member of the workspace, when it does: it names
    /// no package, it asks for the whole workspace, or it names the root's
    /// manifest.
    every_member: Option<&'static str>,
    /// The members `--exclude` takes out of every member.
    excluded: Vec<String>,
}

/// Each cargo build, run or install in `command`, with what it selects. A
/// shell comment is none, and the words after a `--` are the program's.
fn cargo_builds(command: &str) -> Vec<CargoBuild> {
    let command = command.strip_prefix("- ").unwrap_or(command);
    let command = command.strip_prefix("run:").unwrap_or(command).trim_start();
    if command.starts_with('#') {
        return Vec::new();
    }
    let mut out = Vec::new();
    for invocation in command.split(['&', ';', '|']) {
        let tokens: Vec<&str> = invocation.split_whitespace().collect();
        let Some(at) = tokens.iter().position(|t| *t == "cargo") else {
            continue;
        };
        let rest = &tokens[at + 1..];
        // A toolchain, `+1.89`, or one a workflow expression names,
        // `+${{ steps.msrv.outputs.version }}`, over several words.
        let mut sub = 0;
        while let Some(t) = rest.get(sub).filter(|t| t.starts_with('+')) {
            if t.contains("${{") && !t.contains("}}") {
                while rest.get(sub).is_some_and(|t| !t.contains("}}")) {
                    sub += 1;
                }
            }
            sub += 1;
        }
        let Some(&verb) = rest.get(sub) else {
            continue;
        };
        if !matches!(verb, "build" | "b" | "run" | "r" | "install") {
            continue;
        }
        let args: Vec<&str> = rest[sub + 1..].iter().copied().take_while(|t| *t != "--").collect();
        let unquoted = |t: &str| t.trim_matches(|c| c == '\'' || c == '"').to_string();
        let mut build = CargoBuild {
            command: tokens[at..].join(" "),
            ..CargoBuild::default()
        };
        let (mut workspace, mut root_manifest) = (false, false);
        let mut k = 0;
        while k < args.len() {
            let (flag, value) = match args[k].split_once('=') {
                Some((f, v)) if f.starts_with("--") => (f, Some(v.to_string())),
                _ => (args[k], None),
            };
            let takes = matches!(flag, "-p" | "--package" | "--exclude" | "--manifest-path" | "--path");
            let value = if takes && value.is_none() {
                k += 1;
                args.get(k).map(|v| v.to_string())
            } else {
                value
            };
            match (flag, value) {
                ("-p" | "--package", Some(v)) => build.packages.push(unquoted(&v)),
                ("--exclude", Some(v)) => build.excluded.push(unquoted(&v)),
                ("--workspace" | "--all", _) => workspace = true,
                ("--manifest-path" | "--path", Some(v)) => {
                    let v = unquoted(&v);
                    let dir = Path::new(&v);
                    let dir = if dir.file_name().is_some_and(|f| f == "Cargo.toml") {
                        dir.parent().unwrap_or(Path::new(""))
                    } else {
                        dir
                    };
                    match dir.file_name().and_then(|f| f.to_str()) {
                        Some(member) if member != "." => build.packages.push(member.to_string()),
                        _ => root_manifest = true,
                    }
                }
                _ => {}
            }
            k += 1;
        }
        // `cargo install` builds the one crate it installs, from the
        // workspace or a registry: never every member.
        build.every_member = if verb == "install" {
            None
        } else if workspace {
            Some("asks for the whole workspace")
        } else if build.packages.is_empty() && root_manifest {
            Some("names the root manifest and no package")
        } else if build.packages.is_empty() {
            Some("names no package, and the workspace has no default members")
        } else {
            None
        };
        out.push(build);
    }
    out
}

/// Whether the package `name` is one `pattern` names: the name itself, or a
/// glob cargo matches with `*` and `?`. `None` for a pattern with a `[`
/// class, which this does not read.
fn glob_matches(pattern: &str, name: &str) -> Option<bool> {
    fn go(p: &[u8], n: &[u8]) -> bool {
        match (p.first(), n.first()) {
            (None, None) => true,
            (Some(b'*'), _) => go(&p[1..], n) || (!n.is_empty() && go(p, &n[1..])),
            (Some(b'?'), Some(_)) => go(&p[1..], &n[1..]),
            (Some(a), Some(b)) if a == b => go(&p[1..], &n[1..]),
            _ => false,
        }
    }
    (!pattern.contains('[')).then(|| go(pattern.as_bytes(), name.as_bytes()))
}

fn one_fence(root: &Path, fence: &Fence, findings: &mut Vec<String>) -> String {
    let Fence {
        feature,
        declared_by,
        item,
        defined_in,
        definition,
        what,
    } = fence;
    let harnesses = harnesses(feature);
    let who = if harnesses.is_empty() { "no crate".to_string() } else { harnesses.join(" and ") };

    // Who enables the feature, and in which table. The workspace root is
    // read as well as the members: a feature named on a
    // `[workspace.dependencies]` entry is enabled for every member that
    // inherits the dependency, the server among them.
    let mut enablers = Vec::new();
    let mut tests_enable = false;
    let root_manifest = root.join("Cargo.toml");
    for m in std::iter::once(root_manifest.clone()).chain(crate::member_manifests(root)) {
        let Ok(text) = fs::read_to_string(&m) else {
            continue;
        };
        let at_root = m == root_manifest;
        let krate = if at_root {
            "the workspace root".to_string()
        } else {
            m.parent()
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str())
                .unwrap_or("?")
                .to_string()
        };
        let mut table = String::new();
        for line in text.lines() {
            let t = line.trim();
            if t.starts_with('[') {
                table = t.to_string();
                continue;
            }
            if t.starts_with('#') || !t.contains(feature) {
                continue;
            }
            let harness = !at_root && harnesses.contains(&krate.as_str()) && table == "[dependencies]";
            let allowed = table.contains("dev-dependencies")
                || (!at_root && krate == *declared_by && table == "[features]")
                || harness;
            if allowed {
                tests_enable |= table.contains("dev-dependencies");
                if harness {
                    enablers.push(krate.clone());
                }
            } else {
                findings.push(format!(
                    "{krate} enables `{feature}` in {table}: {what} would be in a build that \
                     serves. Only {who} may enable it outside a [dev-dependencies] table."
                ));
            }
        }
    }
    if harnesses.is_empty() && !tests_enable {
        findings.push(format!(
            "no manifest enables `{feature}` for its tests, and one must. The scan cannot find the one \
             legitimate use, so it proves nothing about the others."
        ));
    }
    if enablers.is_empty() && !harnesses.is_empty() {
        findings.push(format!(
            "no manifest enables `{feature}` — not even {}, which must. The scan cannot \
             find the one legitimate use, so it proves nothing about the others.",
            harnesses.join(" or ")
        ));
    }

    // The item is defined, and every definition of it is behind the feature.
    let gates = [
        format!("#[cfg(feature = \"{feature}\")]"),
        format!("#[cfg(any(test, feature = \"{feature}\"))]"),
    ];
    let source = fs::read_to_string(root.join(defined_in)).unwrap_or_default();
    let lines: Vec<&str> = source.lines().collect();
    let mut defined = 0usize;
    for (i, line) in lines.iter().enumerate() {
        if !line.trim_start().starts_with(definition) {
            continue;
        }
        defined += 1;
        // The attributes and doc comments directly above the definition.
        let gated = lines[..i]
            .iter()
            .rev()
            .map(|l| l.trim())
            .take_while(|l| l.starts_with("#[") || l.starts_with("///"))
            .any(|l| gates.iter().any(|g| l == g));
        if !gated {
            findings.push(format!(
                "{defined_in}:{} defines `{item}` not behind `{}`: {what} is in every build, and \
                 the fixture pair that fails to name it proves nothing.",
                i + 1,
                gates[1],
            ));
        }
    }
    if defined == 0 {
        findings.push(format!(
            "{defined_in} no longer defines `{item}` (`{definition}`): the fixture pair that fails \
             to name it would fail for a missing item, gated or not, and certify nothing. Point the \
             fence at where it is defined now."
        ));
    }

    // Who names the item outside a test. A crate's `tests` directory is a
    // test, and so is a `#[cfg(test)]` item of its `src` — a unit-test
    // module, which a serving build never compiles: engram-server's own unit
    // tests arm the column-rewrite and schema-declare hooks from
    // `src/admin.rs`'s.
    let mut files = Vec::new();
    crate::rust_files(&root.join("crates"), &mut files);
    let mut scanned = 0usize;
    let home = format!("crates/{declared_by}/");
    for f in &files {
        let rel = rel(root, f);
        if rel.contains("/tests/") || rel.contains("/benches/") || rel.contains("/examples/") {
            continue;
        }
        scanned += 1;
        if rel.starts_with(&home) || harnesses.iter().any(|h| rel.starts_with(&format!("crates/{h}/"))) {
            continue;
        }
        if fs::read_to_string(f).is_ok_and(|t| non_test_lines(&t).iter().any(|(_, l)| l.contains(item))) {
            findings.push(format!(
                "{rel} names `{item}`: outside {declared_by} and {who}, only a test may."
            ));
        }
    }
    format!(
        "`{feature}` enabled for serving builds by [{}] only, `{item}` defined {defined} time(s) \
         behind it, and checked in {scanned} non-test source files",
        enablers.join(", ")
    )
}

// ─── Measurement switches: what only a measurement build turns on ──────────

/// A cargo feature that builds a measurement arm: a security mechanism's
/// work compiled out, or a lever a test pulls to take it away, so its cost
/// can be measured against none (remediation plan V12). A serving build
/// with one on keeps a mechanism's promise only until the lever moves, or
/// not at all.
struct Switch {
    feature: &'static str,
    /// The crates whose `[features]` table may name it, under its own key
    /// only: the crate that declares it, and those that forward it under the
    /// same name to a measurement build that asks for it on the command line.
    /// Each must declare it, so the list stays exact.
    named_by: &'static [&'static str],
    /// The crate whose own `[dev-dependencies]` may enable it, for a lever
    /// that changes nothing until a test pulls it; `None` for a switch that
    /// changes a build by being on, which no dependency table may turn on.
    own_tests: Option<&'static str>,
    /// The sources it takes effect in. Each must still gate code on it, or
    /// the rule holds a name that switches nothing.
    gates_in: &'static [&'static str],
    /// What a serving build would hold if it were on.
    what: &'static str,
}

const SWITCHES: &[Switch] = &[
    // RP3's two-build arm (remediation plan V12): every cancellation
    // checkpoint compiled out, so their cost is measured against none.
    Switch {
        feature: "no-cancel-checkpoints",
        named_by: &["engram-cypher", "engram-graph", "engram-bench"],
        own_tests: None,
        gates_in: &["crates/engram-cypher/src/cancel.rs", "crates/engram-graph/src/cancel.rs"],
        what: "a statement nothing can stop: not its timeout, not a RESET, not its client going away",
    },
    // RP6's same-binary arms: levers a test pulls, off until it does.
    Switch {
        feature: "commit-word-levers",
        named_by: &["engram-graph"],
        own_tests: Some("engram-graph"),
        gates_in: &["crates/engram-graph/src/lib.rs"],
        what: "a lever that serves a kept cache while a commit of its graph is publishing",
    },
    // RP6's +8-byte arm: the second build of a two-build A/B.
    Switch {
        feature: "graph-pad-for-measurement",
        named_by: &["engram-graph"],
        own_tests: None,
        gates_in: &["crates/engram-graph/src/lib.rs"],
        what: "a `Graph` of another size than the one measured",
    },
    // RP8's same-binary arm.
    Switch {
        feature: "plaintext-refusal-lever",
        named_by: &["engram-store", "engram-bench"],
        own_tests: Some("engram-store"),
        gates_in: &["crates/engram-store/src/sst.rs"],
        what: "a lever that serves a value in the clear from a sealed store's file, as a writer with the \
               integrity key and no seal could put it there",
    },
];

/// Where the switches that change a build by being on are listed for the
/// server's boot, which refuses by name to serve a build holding one unless
/// it is told it serves a measurement (`ServerConfig::measurement_build`):
/// the file, and how the list's function begins.
const MEASUREMENT_BUILD_LIST: (&str, &str) = ("crates/engram-graph/src/lib.rs", "pub fn measurement_build(");

/// The lines of the function `text` defines with a line beginning
/// `definition`, up to the brace that closes it at the definition's own
/// indentation; `None` when no line begins so.
fn function_body<'a>(text: &'a str, definition: &str) -> Option<Vec<&'a str>> {
    let lines: Vec<&str> = text.lines().collect();
    function_span(&lines, definition).map(|span| lines[span].to_vec())
}

/// Where in `lines` [`function_body`] finds the function.
fn function_span(lines: &[&str], definition: &str) -> Option<std::ops::Range<usize>> {
    let at = lines.iter().position(|l| l.trim_start().starts_with(definition))?;
    let indent = lines[at].len() - lines[at].trim_start().len();
    let close = format!("{}}}", " ".repeat(indent));
    let end = lines[at..].iter().position(|l| *l == close).map_or(lines.len(), |n| at + n + 1);
    Some(at..end)
}

/// How many lines of `text` change code on `feature`: an attribute that
/// compiles code in or out on it, `#[cfg(…)]` or `#[cfg_attr(…)]`, or a
/// `cfg!` that branches on it. A line that only reports the switch is none:
/// a const or static whose value is the switch's `cfg!` and nothing else, as
/// engram-cypher's `CHECKPOINTS_COMPILED_OUT` is, the `cfg!` of the boot's
/// list ([`MEASUREMENT_BUILD_LIST`]), or a comment.
fn gating_lines(text: &str, feature: &str) -> usize {
    let gate = format!("feature = \"{feature}\"");
    let report = format!("cfg!({gate})");
    let lines: Vec<&str> = text.lines().collect();
    let list = function_span(&lines, MEASUREMENT_BUILD_LIST.1).unwrap_or(0..0);
    lines
        .iter()
        .enumerate()
        .filter(|(n, l)| {
            let t = l.trim_start();
            if t.starts_with("//") || !t.contains(&gate) {
                return false;
            }
            if t.starts_with("#[cfg(") || t.starts_with("#[cfg_attr(") || t.starts_with("#![cfg") {
                return true;
            }
            let reports = (t.contains("const ") || t.contains("static "))
                && t.split_once('=').is_some_and(|(_, v)| v.trim().trim_end_matches(';').trim_start_matches('!') == report);
            t.contains("cfg!(") && !reports && !list.contains(n)
        })
        .count()
}

fn measurement_switches(root: &Path, findings: &mut Vec<String>) -> String {
    let mut reports = Vec::new();
    for switch in SWITCHES {
        reports.push(one_switch(root, switch, findings));
    }
    reports.push(measurement_builds_refused(root, findings));
    reports.join("; ")
}

/// Where a build holding a measurement switch is refused by name, each before
/// it opens anything (ledger L-1218): the file, how the function that asks
/// begins, what it opens that the refusal must come before, and who it is.
/// The tests drive the boot and the library's open with a switch they say the
/// build holds (`engram_graph::pretend_measurement_switch_for_test`); nothing
/// drives the binary's, and a refusal taken out of any of the three would
/// leave every test green while a measurement build served or wrote first.
const MEASUREMENT_BUILD_REFUSED_IN: &[(&str, &str, &str, &str)] = &[
    (
        "crates/engram-server/src/lib.rs",
        "pub(crate) fn boot(",
        "make_store()",
        "the server's boot, before it opens its store",
    ),
    (
        "crates/engram-server/src/main.rs",
        "fn main(",
        "DirLock::acquire(",
        "the server binary, before it locks its data directory",
    ),
    (
        "crates/engram/src/database.rs",
        "pub fn open(",
        "DirLock::acquire(",
        "the library's open, before it locks its data directory",
    ),
];

/// The refusal, as each of them asks for it: of the switches this build
/// holds, whitespace aside.
const MEASUREMENT_BUILD_REFUSAL: &str = "measurement_build_admitted(&engram_graph::measurement_build()";

/// Each place in [`MEASUREMENT_BUILD_REFUSED_IN`] asks for the refusal before
/// what it opens, and its answer decides: a `?` ends the statement it starts,
/// or it is what an `if let Err(` tests whose block exits or returns.
fn measurement_builds_refused(root: &Path, findings: &mut Vec<String>) -> String {
    let needle: String = MEASUREMENT_BUILD_REFUSAL.split_whitespace().collect();
    for &(file, definition, opens, who) in MEASUREMENT_BUILD_REFUSED_IN {
        let text = fs::read_to_string(root.join(file)).unwrap_or_default();
        let Some(body) = function_body(&text, definition) else {
            findings.push(format!(
                "{file} no longer defines `{definition}`: the rule cannot find {who}, where a measurement build is \
                 refused. Point it at where that is now."
            ));
            continue;
        };
        // The body as code: comments and string contents blanked, and every
        // space gone, so a call over several lines reads as one.
        let code: String = body.iter().map(|l| blank_literals(l)).collect::<String>().split_whitespace().collect();
        let opened = code.find(opens);
        if opened.is_none() {
            findings.push(format!(
                "{file}'s `{definition}` no longer holds `{opens}`: the rule cannot say that {who} refuses a \
                 measurement build first. Point it at what it opens first now."
            ));
        }
        match code.find(&needle) {
            None => findings.push(format!(
                "{file}'s `{definition}` does not ask `{MEASUREMENT_BUILD_REFUSAL}`: {who}, a build compiled with a \
                 switch that changes it by being on would go on as if no measurement had asked for it. Ask it there, \
                 before `{opens}`."
            )),
            Some(at) if opened.is_some_and(|o| o < at) => findings.push(format!(
                "{file}'s `{definition}` asks `{MEASUREMENT_BUILD_REFUSAL}` after `{opens}`: {who}, a measurement \
                 build has opened or locked what it is then refused over. Ask it first."
            )),
            Some(at) if !refusal_decides(&code, at) => findings.push(format!(
                "{file}'s `{definition}` asks `{MEASUREMENT_BUILD_REFUSAL}`, and its answer decides nothing: {who}, a \
                 refused build would go on. End the statement with `?`, or exit in the `if let Err(` that tests it."
            )),
            Some(_) => {}
        }
    }
    format!(
        "a measurement build refused in {} places before what each opens",
        MEASUREMENT_BUILD_REFUSED_IN.len()
    )
}

/// Whether the refusal that starts at `at` in `code` (code with no spaces)
/// decides: a `?` follows its call before its statement ends, or it is what
/// an `if let Err(` tests, and that block exits or returns.
fn refusal_decides(code: &str, at: usize) -> bool {
    let start = code[..at].rfind([';', '{', '}']).map_or(0, |s| s + 1);
    let Some(open) = code[at..].find('(').map(|o| at + o) else {
        return false;
    };
    let mut depth = 0usize;
    let mut end = None;
    for (i, c) in code[open..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    end = Some(open + i + 1);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(end) = end else {
        return false;
    };
    let rest = &code[end..];
    let statement = &rest[..rest.find([';', '{', '}']).unwrap_or(rest.len())];
    if statement.contains('?') {
        return true;
    }
    if !code[start..at].contains("ifletErr(") || !rest.starts_with('{') {
        return false;
    }
    // The `if let Err(` block, to its closing brace.
    let mut depth = 0usize;
    for (i, c) in rest.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    let block = &rest[..i];
                    return block.contains("exit(") || block.contains("return");
                }
            }
            _ => {}
        }
    }
    false
}

fn one_switch(root: &Path, switch: &Switch, findings: &mut Vec<String>) -> String {
    let Switch {
        feature,
        named_by,
        own_tests,
        gates_in,
        what,
    } = switch;

    // Every line that names the switch, in every manifest, the workspace
    // root's among them: a feature named on a `[workspace.dependencies]`
    // entry is on for every member that inherits it, the server among them.
    // A feature list may span lines, so what a line is in is its table and,
    // in `[features]`, the key it continues.
    let mut declared = BTreeSet::new();
    let mut manifests = 0usize;
    let root_manifest = root.join("Cargo.toml");
    for m in std::iter::once(root_manifest.clone()).chain(crate::member_manifests(root)) {
        let Ok(text) = fs::read_to_string(&m) else {
            continue;
        };
        manifests += 1;
        let at_root = m == root_manifest;
        let krate = if at_root {
            "the workspace root".to_string()
        } else {
            m.parent()
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str())
                .unwrap_or("?")
                .to_string()
        };
        let mut table = String::new();
        let mut key = String::new();
        for line in text.lines() {
            let t = line.trim();
            if t.starts_with('[') && !t.starts_with("[\"") {
                table = t.to_string();
                key.clear();
                continue;
            }
            if t.starts_with('#') {
                continue;
            }
            if table == "[features]" {
                if let Some((k, _)) = t.split_once('=') {
                    key = k.trim().to_string();
                    if key == *feature {
                        declared.insert(krate.clone());
                    }
                }
            }
            if !t.contains(feature) {
                continue;
            }
            // In `[features]`, only the switch's own key: its declaration, or
            // the same-named forward a measurement build asks for. Another
            // key would carry it under another name, into a default or into
            // a dependency table this scan never sees name it.
            let refused = if at_root {
                Some("the workspace root's manifest".to_string())
            } else if table == "[features]" {
                if key == "default" {
                    Some(format!("{krate}'s default features"))
                } else if !named_by.contains(&krate.as_str()) {
                    Some(format!("{krate}'s [features] table"))
                } else if key != *feature {
                    Some(format!("{krate}'s [features] table under `{key}`, an alias that carries it by another name"))
                } else {
                    None
                }
            } else if table.contains("dev-dependencies") {
                (*own_tests != Some(krate.as_str())).then(|| format!("{krate}'s {table}"))
            } else {
                Some(format!("{krate}'s {table}"))
            };
            if let Some(place) = refused {
                findings.push(format!(
                    "`{feature}` is named in {place}: {what} would be in a build nobody asked for \
                     on the command line. Only its own `{feature}` key in the [features] tables of {} \
                     may name it{}.",
                    named_by.join(", "),
                    own_tests.map_or(String::new(), |c| format!(", and {c}'s own [dev-dependencies]")),
                ));
            }
        }
    }

    // The repository's own build definitions — its cargo configuration, its
    // build scripts, its workflows — run for every build made in the tree, a
    // release's among them, and a rustflag `--cfg feature="…"` turns a
    // switch on with no manifest naming it, as `--all-features` turns on
    // every one. None may name one, or ask for all of them.
    let mut definitions = vec![root.join(".cargo/config.toml"), root.join(".cargo/config")];
    definitions.extend(
        crate::member_manifests(root)
            .iter()
            .filter_map(|m| m.parent().map(|p| p.join("build.rs"))),
    );
    if let Ok(entries) = fs::read_dir(root.join(".github/workflows")) {
        let mut workflows: Vec<_> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "yml" || x == "yaml"))
            .collect();
        workflows.sort();
        definitions.extend(workflows);
    }
    let mut build_definitions = 0usize;
    for file in &definitions {
        let Ok(text) = fs::read_to_string(file) else {
            continue;
        };
        build_definitions += 1;
        let asks = |needle: &str| text.lines().any(|l| !l.trim().starts_with('#') && l.contains(needle));
        let how = if asks(feature) {
            Some("named in")
        } else if asks("--all-features") {
            Some("turned on with `--all-features` by")
        } else {
            None
        };
        if let Some(how) = how {
            findings.push(format!(
                "`{feature}` is {how} {}, a build definition the repository runs: {what} would be in \
                 every build it makes, a release among them. Only a measurement's own command line may ask \
                 for it.",
                rel(root, file)
            ));
        }
    }
    for krate in *named_by {
        if !declared.contains(*krate) {
            findings.push(format!(
                "{krate} does not declare `{feature}` in its [features] table: the rule lets it \
                 name a switch it does not have. Take it off the switch's list, or declare it."
            ));
        }
    }

    // The switch still switches something: code compiled in or out on it, or
    // a branch on it. A const that only reports it, or the boot's list, would
    // hold the rule up with every gate gone, and the boot would refuse a
    // build the switch no longer changes.
    for file in *gates_in {
        let gated = fs::read_to_string(root.join(file)).is_ok_and(|t| gating_lines(&t, feature) > 0);
        if !gated {
            findings.push(format!(
                "{file} gates nothing on `{feature}`: the switch's measurement arm is the build \
                 without it, and the rule holds a name that changes nothing. Point the rule at \
                 where the switch takes effect now."
            ));
        }
    }

    // What the manifests cannot hold: a build asked for the switch on its
    // command line. A switch that changes a build by being on is listed for
    // the server's boot, which refuses to serve the build unless it is told
    // it serves a measurement; a lever changes nothing until it is pulled,
    // and nothing that serves can pull one.
    if own_tests.is_none() {
        let (file, definition) = MEASUREMENT_BUILD_LIST;
        let text = fs::read_to_string(root.join(file)).unwrap_or_default();
        match function_body(&text, definition) {
            None => findings.push(format!(
                "{file} no longer defines `{definition}`: the server's boot refuses a measurement build by the \
                 switches that list names, and the rule cannot find it, so a build asked for `{feature}` on its \
                 command line would boot and serve. Point the rule at where the list is now."
            )),
            // Named as an entry's first field, `("name", what)`, on its line
            // or the line after: not in a `cfg!` beside the entry.
            Some(body)
                if !body.iter().any(|l| {
                    let entry = format!("\"{feature}\",");
                    l.trim_start().starts_with(&entry) || l.contains(&format!("({entry}"))
                }) =>
            {
                findings.push(format!(
                    "`{feature}` changes a build by being on, and {file}'s `measurement_build` does not name it: a \
                     server built with it on its command line boots and serves {what}, as if no measurement had \
                     asked for it. Name it there."
                ))
            }
            Some(_) => {}
        }
    }
    format!(
        "`{feature}` named by [{}] only, gating code in {} source file(s), across {manifests} manifests \
         and {build_definitions} build definitions",
        declared.iter().cloned().collect::<Vec<_>>().join(", "),
        gates_in.len(),
    )
}

// ─── The file-writer register ───────────────────────────────────────────────

/// The classes a file writer can be in.
const CLASSES: &[(&str, &str)] = &[
    (
        "store-values",
        "the store's own values: ciphertext exactly when the store was given sealed values",
    ),
    ("sealed", "sealed by this code before it is written"),
    ("shape-only", "structure without values"),
    ("not-tenant-data", "nothing a tenant wrote"),
    (
        "unsealed-tenant-data",
        "tenant data in plaintext, outside the store's sealing — must name the step that seals it",
    ),
];

/// The writers reviewed for the `shape-only` class, and why: `(path,
/// function, why)`.
///
/// # The rule for retrieval structures (remediation plan NEW-6)
///
/// `shape-only` is the one class that says "no value is in this file", and a
/// wrong claim of it is a leak nothing else catches: a store-values writer
/// seals exactly when the store does, a shape-only one never does. The files
/// retrieval adds — a persisted HNSW graph, a vector filter column, a
/// multivector token matrix, a sparse posting list, a persisted term or
/// trigram index — look like structure and are not: a neighbour list is a map
/// of which values lie close together, a posting list says which rows hold a
/// term. Each is `store-values`, and seals each record through
/// `AtRest::seal_sidecar` under the graph's `(realm, ns)` key, with the
/// binding engram-store's `at_rest` module documents.
///
/// So the register refuses `shape-only` for any writer not listed here — any
/// writer, not only one its description calls a sidecar, because the word is
/// prose and the class is the claim. A new writer that believes it holds no
/// value is reviewed onto this list with the reason, or classified
/// `store-values`. A listed writer the register no longer calls shape-only is
/// stale, and refused too.
const SHAPE_ONLY_REVIEWED: &[(&str, &str, &str)] = &[(
    "crates/engram-graph/src/derived_sidecar.rs",
    "create",
    "the derived sidecar: adjacency and label membership, which inside the store are index-row keys \
     with empty values — the graph's shape the segment files' keys already carry in the clear, and \
     no value. It is bound to its graph by the (realm, ns) prefix in its table-of-contents check \
     (remediation plan NEW-5, the hash), which refuses a file renamed or copied into another graph's \
     place. In a store sealed at rest that check is a MAC under the graph's own key (the \
     namespace's own key since NEW-3, the realm and namespace bound in: NEW-5's MAC, R3, \
     re-reviewed when it landed and again when its key became the namespace's), \
     which refuses one a keyless writer recomputed or wrote, and the sealed store refuses a file \
     without the MAC by name. What it holds stays readable on the disk, as the segment keys do: \
     shape, and no value.",
), (
    "crates/engram-graph/src/derived_sidecar.rs",
    "finish",
    "the rename that publishes the file `create` wrote, with its directory sync (remediation plan \
     M18): the same derived sidecar, under the review above, and nothing more written.",
), (
    "crates/engram-graph/src/derived_sidecar.rs",
    "set_aside",
    "the rename of a derived sidecar a start refused as ahead of its store, which the disk would not \
     remove, to a name no start reads (ledger L-1913), with its directory sync: the same file, under \
     the review above, and nothing written. A shred of the realm and a drop of the namespace sweep \
     it as they sweep the sidecar.",
)];

/// Crates whose non-test code is NOT scanned: harnesses, not engines.
const UNSCANNED: &[&str] = &["crates/engram-bench/", "crates/engram-sim/"];

/// What makes a line a file writer.
const WRITERS: &[&str] = &[
    "fs::write(",
    "File::create(",
    "File::options(",
    "OpenOptions::new(",
    "fs::copy(",
    "fs::rename(",
    "fs::hard_link(",
    // The Win32 call the keystore creates its owner-only files with on
    // Windows (remediation plan M17): a writer the standard library's names
    // above would not see.
    "CreateFileW(",
];

/// What makes a line one that publishes a file under a name: a rename or a
/// link, which a power loss can undo until the directory holding the name is
/// synced (remediation plan M18). `MoveFileExW(` is the Win32 rename the
/// keystore writes through on Windows, where a directory cannot be synced: a
/// rename the standard library's names would not see; and
/// `SetFileInformationByHandle(` the one it makes with POSIX semantics where
/// another process holds the file it replaces open (L-1852), the only use of
/// that call in the scanned code.
const RENAMES: &[&str] = &["fs::rename(", "fs::hard_link(", "MoveFileExW(", "SetFileInformationByHandle("];

/// The call that makes a rename durable: engram-log's, the one rule every
/// rename keeps (on Windows a no-op, as its own documentation says why).
const DIRECTORY_SYNC: &str = "sync_parent_dir(";

/// The register's `durable rename` column: `(value, meaning)`.
const RENAME_COLUMN: &[(&str, &str)] = &[
    (
        "durable",
        "publishes by rename or link, and syncs the directory after the last one before it returns",
    ),
    ("none", "renames and links nothing"),
];

/// One entry of the file-writer register: the line it is on, and its columns.
struct RegisterEntry<'a> {
    line: usize,
    path: &'a str,
    func: &'a str,
    sites: &'a str,
    class: &'a str,
    rename: &'a str,
    what: &'a str,
}

/// The register's columns, as its header names them.
const REGISTER_COLUMNS: &str = "path | function | sites | class | durable rename | what";

/// Every entry of `register`, in order: `Ok` for a line of the register's
/// columns ([`REGISTER_COLUMNS`]), `Err(line)` for one of any other shape.
/// Blank lines and comments are no entry. The one reader of the register, so
/// every rule over it reads the columns it has: when a column was added once,
/// a rule that still destructured the old shape matched no entry and checked
/// nothing, while its fixture, in the old shape too, kept passing.
fn register_entries(register: &str) -> impl Iterator<Item = Result<RegisterEntry<'_>, usize>> {
    register.lines().enumerate().filter_map(|(n, line)| {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            return None;
        }
        let cols: Vec<&str> = t.split('|').map(str::trim).collect();
        Some(match cols[..] {
            [path, func, sites, class, rename, what] => Ok(RegisterEntry {
                line: n + 1,
                path,
                func,
                sites,
                class,
                rename,
                what,
            }),
            _ => Err(n + 1),
        })
    })
}

fn file_writer_register(root: &Path, findings: &mut Vec<String>) -> String {
    let register_path = root.join("xtask").join("file-writers.txt");
    let Ok(register) = fs::read_to_string(&register_path) else {
        findings.push("xtask/file-writers.txt is missing — every writer is unclassified".into());
        return "file-writer register missing".into();
    };

    // (path, function) → (sites, class)
    let mut listed: BTreeMap<(String, String), (usize, String)> = BTreeMap::new();
    // (path, function) → its `durable rename` column, and the line it is on.
    let mut durable: BTreeMap<(String, String), (String, usize)> = BTreeMap::new();
    // The `unsealed-tenant-data` entries: (line, path, function, what).
    let mut unsealed: Vec<(usize, String, String, String)> = Vec::new();
    for entry in register_entries(&register) {
        let RegisterEntry { line: n, path, func, sites, class, rename, what } = match entry {
            Ok(e) => e,
            Err(n) => {
                findings.push(format!("file-writers.txt:{n}: expected `{REGISTER_COLUMNS}`"));
                continue;
            }
        };
        if !RENAME_COLUMN.iter().any(|(v, _)| *v == rename) {
            findings.push(format!(
                "file-writers.txt:{n}: the durable-rename column says `{rename}` (one of {})",
                RENAME_COLUMN.iter().map(|(v, _)| *v).collect::<Vec<_>>().join(", ")
            ));
        }
        durable.insert((path.to_string(), func.to_string()), (rename.to_string(), n));
        if !CLASSES.iter().any(|(c, _)| *c == class) {
            findings.push(format!(
                "file-writers.txt:{n}: unknown class `{class}` (one of {})",
                CLASSES.iter().map(|(c, _)| *c).collect::<Vec<_>>().join(", ")
            ));
        }
        if class == "unsealed-tenant-data" {
            unsealed.push((n, path.to_string(), func.to_string(), what.to_string()));
        }
        if what.is_empty() {
            findings.push(format!("file-writers.txt:{n}: say what it writes"));
        }
        let Ok(sites) = sites.parse::<usize>() else {
            findings.push(format!("file-writers.txt:{n}: `{sites}` is not a count"));
            continue;
        };
        listed.insert((path.to_string(), func.to_string()), (sites, class.to_string()));
    }

    // What the code actually does.
    let mut files = Vec::new();
    crate::rust_files(&root.join("crates"), &mut files);
    let mut found: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut renaming: BTreeSet<(String, String)> = BTreeSet::new();
    let mut unsynced: Vec<(String, String, usize)> = Vec::new();
    let mut scanned = 0usize;
    for f in &files {
        let rel = rel(root, f);
        if !rel.contains("/src/") || UNSCANNED.iter().any(|u| rel.starts_with(u)) {
            continue;
        }
        let Ok(text) = fs::read_to_string(f) else {
            continue;
        };
        scanned += 1;
        for (func, _line) in writer_sites(&text) {
            *found.entry((rel.clone(), func)).or_default() += 1;
        }
        for s in scan_sites(&text) {
            if s.kind == SiteKind::Rename {
                renaming.insert((rel.clone(), s.func));
            }
        }
        for (func, line) in unsynced_renames(&text) {
            unsynced.push((rel.clone(), func, line));
        }
    }

    // The durable-rename rule (remediation plan M18): every rename or link
    // is followed by a sync of its directory before its function returns,
    // and the register says which writers publish so. It proves itself on
    // its fixture first.
    let fixture = unsynced_renames(DURABLE_RENAME_FIXTURE);
    let fixture_caught =
        fixture == [("forgets".to_string(), 7), ("syncs_too_soon".to_string(), 12)];
    if !fixture_caught {
        findings.push(format!(
            "the durable-rename rule found {fixture:?} in its fixture, where two renames — \
             `forgets` on line 7 and `syncs_too_soon` on line 12 — are not followed by a \
             directory sync: it would certify nothing"
        ));
    }
    for (path, func, line) in &unsynced {
        findings.push(format!(
            "RENAME NOT MADE DURABLE: {path}:{line} `{func}` publishes a file by rename or link \
             and returns without syncing the directory after it — a power loss can undo the \
             rename after the caller was told it was done (a key row, a nonce-stream fence or an \
             audit record lost). Call engram_log::sync_parent_dir on the published path after \
             the last rename."
        ));
    }
    for (key, (column, n)) in &durable {
        let renames = renaming.contains(key);
        let (path, func) = key;
        match (column.as_str(), renames) {
            ("none", true) => findings.push(format!(
                "file-writers.txt:{n}: {path} `{func}` renames or links a file and its \
                 durable-rename column says `none`: say `durable`, and sync the directory after \
                 the rename"
            )),
            ("durable", false) => findings.push(format!(
                "file-writers.txt:{n}: {path} `{func}` claims a durable rename and renames \
                 nothing: say `none`"
            )),
            _ => {}
        }
    }

    for ((path, func), n) in &found {
        match listed.get(&(path.clone(), func.clone())) {
            None => findings.push(format!(
                "UNCLASSIFIED FILE WRITER: {path} `{func}` writes a file ({n} site(s)) and is not \
                 in xtask/file-writers.txt. Say whether it holds tenant data and whether it is \
                 sealed."
            )),
            Some((listed_n, _)) if listed_n != n => findings.push(format!(
                "{path} `{func}` has {n} file-writing site(s); the register says {listed_n}. A \
                 new site is a new decision — classify it."
            )),
            Some(_) => {}
        }
    }
    for (path, func) in listed.keys() {
        if !found.contains_key(&(path.clone(), func.clone())) {
            findings.push(format!(
                "file-writers.txt lists {path} `{func}`, which writes no file any more — remove \
                 it, so the register stays a description of the code."
            ));
        }
    }
    if found.is_empty() {
        findings.push(
            "the scan found no file writer at all — the WAL alone has three, so the scan is \
             broken, not the tree clean"
                .into(),
        );
    }

    // The sealing-step rule: an `unsealed-tenant-data` writer names the step
    // that seals it, so the register says how each plaintext writer ends. It
    // proves itself on its fixture first.
    let fixture_unnamed = unnamed_sealing_steps(SEALING_STEP_FIXTURE);
    let fixture_stepped = fixture_unnamed == [3, 4];
    if !fixture_stepped {
        findings.push(format!(
            "the sealing-step rule found {fixture_unnamed:?} in its fixture, where the unsealed-tenant-data \
             writers on lines 3 (it names no step) and 4 (it says \"{SEALING_STEP}\" and names nothing) must be \
             refused, and the one on line 2 and the sealed writer on line 5 passed: it would certify nothing"
        ));
    }
    for n in unnamed_sealing_steps(&register) {
        findings.push(format!(
            "file-writers.txt:{n}: an unsealed-tenant-data writer must name the step that seals it, in its \
             entry's words \"{SEALING_STEP}…\""
        ));
    }

    // The release rule (the security plan's NEW-11): an `unsealed-tenant-data`
    // writer names its refusal, and calls it before it writes. It proves
    // itself on its fixture first.
    let fixture_unreleased = unreleased_writers(UNRELEASED_REGISTER_FIXTURE, &|path| {
        (path == "crates/x/src/dump.rs").then(|| UNRELEASED_SOURCE_FIXTURE.to_string())
    });
    let fixture_lines: Vec<usize> = fixture_unreleased.iter().map(|(n, ..)| *n).collect();
    let fixture_released = fixture_lines == [3, 4, 5, 6];
    if !fixture_released {
        findings.push(format!(
            "the release rule found {fixture_unreleased:?} in its fixture, where the writers on lines 3 (it names no \
             refusal), 4 (it calls its refusal after it writes), 5 (it never calls it) and 6 (it names a refusal \
             its file does not define) must be refused and the one on line 2 passed: it would certify nothing"
        ));
    }
    let register_of_unsealed: String = unsealed
        .iter()
        .map(|(_, p, f, w)| format!("{p} | {f} | 1 | unsealed-tenant-data | none | {w}\n"))
        .collect();
    let lines_of: Vec<usize> = unsealed.iter().map(|(n, ..)| *n).collect();
    for (i, path, func, why) in unreleased_writers(&register_of_unsealed, &|path| fs::read_to_string(root.join(path)).ok()) {
        findings.push(format!(
            "file-writers.txt:{}: {path} `{func}` writes tenant data in the clear (unsealed-tenant-data) and {why}. \
             Name, in backquotes, the function that refuses it where it must not write — a sealed store's values \
             in the clear without the release they need — and call it before the first write",
            lines_of.get(i - 1).copied().unwrap_or(0)
        ));
    }

    // The retrieval-structure rule (remediation plan NEW-6): `shape-only` only
    // where it was reviewed. It proves itself on its fixture first.
    let refused = unreviewed_shape_only(SHAPE_ONLY_FIXTURE);
    let fixture_refused =
        refused == [(3, "crates/engram-store/src/hnsw.rs".to_string(), "persist".to_string())];
    if !fixture_refused {
        findings.push(format!(
            "the shape-only rule found {refused:?} in its fixture, where one writer — the HNSW \
             sidecar on line 3 — claims shape-only without a review: it would certify nothing"
        ));
    }
    for (n, path, func) in unreviewed_shape_only(&register) {
        findings.push(format!(
            "file-writers.txt:{n}: {path} `{func}` claims `shape-only`, and only a reviewed writer \
             may (SHAPE_ONLY_REVIEWED in xtask/src/hygiene.rs). A retrieval structure — an HNSW \
             graph, a vector filter column, a token matrix, a posting list, a term or trigram \
             index — carries plaintext or its geometry: classify it `store-values`, and seal each \
             record through `AtRest::seal_sidecar` under the graph's namespace key, bound to realm, \
             namespace, index, token, format, record index and vintage as engram-store's at_rest \
             module documents. A writer that truly holds no value \
             is reviewed onto the list with why."
        ));
    }
    for (path, func, _) in SHAPE_ONLY_REVIEWED {
        let shape_only = listed
            .get(&(path.to_string(), func.to_string()))
            .is_some_and(|(_, class)| class == "shape-only");
        if !shape_only {
            findings.push(format!(
                "SHAPE_ONLY_REVIEWED lists {path} `{func}`, which file-writers.txt does not list as \
                 shape-only: remove the stale entry, so the list stays a record of what was reviewed"
            ));
        }
    }

    let mut by_class: BTreeMap<&str, usize> = BTreeMap::new();
    for (key, n) in &found {
        if let Some((_, class)) = listed.get(key) {
            *by_class
                .entry(CLASSES.iter().find(|(c, _)| c == class).map_or("?", |(c, _)| c))
                .or_default() += n;
        }
    }
    format!(
        "file writers: {} site(s) in {} function(s) across {scanned} engine source files, \
         classified {}; shape-only for {} reviewed writer(s) only ({}); {} publish by a durable \
         rename, {} rename(s) not made durable ({}); {} unsealed writer(s), each naming the step that seals it \
         ({}) and refusing before it writes ({})",
        found.values().sum::<usize>(),
        found.len(),
        by_class
            .iter()
            .map(|(c, n)| format!("{c}={n}"))
            .collect::<Vec<_>>()
            .join(" "),
        SHAPE_ONLY_REVIEWED.len(),
        if fixture_refused { "fixture refused" } else { "fixture NOT refused" },
        renaming.len(),
        unsynced.len(),
        if fixture_caught { "fixture caught" } else { "fixture NOT caught" },
        unsealed.len(),
        if fixture_stepped { "fixture refused" } else { "fixture NOT refused" },
        if fixture_released { "fixture refused" } else { "fixture NOT refused" },
    )
}

/// The words an `unsealed-tenant-data` entry names the step that seals it
/// with.
const SEALING_STEP: &str = "the step that seals it is ";

/// The line of every `unsealed-tenant-data` entry of `register` that does not
/// name the step that seals it: its `what` column does not say
/// [`SEALING_STEP`], or says it and names nothing after it. A writer of any
/// other class is free of the rule.
fn unnamed_sealing_steps(register: &str) -> Vec<usize> {
    register_entries(register)
        .flatten()
        .filter(|e| e.class == "unsealed-tenant-data")
        .filter(|e| {
            e.what.split_once(SEALING_STEP).is_none_or(|(_, step)| {
                step.trim_matches(|c: char| c.is_whitespace() || c.is_ascii_punctuation()).is_empty()
            })
        })
        .map(|e| e.line)
        .collect()
}

/// The sealing-step rule's fixture: `staged` (line 2) names the step that
/// seals it, and passes; `unstaged` (line 3) names none, and `empty` (line 4)
/// says the words and names nothing after them — each refused. `sealed`
/// (line 5) names no step, and is of a class the rule does not hold.
const SEALING_STEP_FIXTURE: &str = concat!(
    "# path | function | sites | class | durable rename | what it writes\n",
    "crates/x/src/dump.rs | staged | 1 | unsealed-tenant-data | none | a dump, refused by `refuse_sealed`; the step that seals it is a later one\n",
    "crates/x/src/dump.rs | unstaged | 1 | unsealed-tenant-data | none | a dump, refused by `refuse_sealed`, and sealed some day\n",
    "crates/x/src/dump.rs | empty | 1 | unsealed-tenant-data | none | a dump, refused by `refuse_sealed`; the step that seals it is .\n",
    "crates/x/src/dump.rs | sealed | 1 | sealed | none | a dump, sealed before it is written\n",
);

/// The release rule's fixture: a register whose five `unsealed-tenant-data`
/// writers live in [`UNRELEASED_SOURCE_FIXTURE`]. `guarded` (line 2) names
/// its refusal and calls it before it writes, and passes; `unnamed` (line 3)
/// names none, `late` (line 4) calls it after its write, `ignores` (line 5)
/// mentions it only in a comment, and `undefined` (line 6) calls, before it
/// writes, a refusal its file does not define — each refused.
const UNRELEASED_REGISTER_FIXTURE: &str = concat!(
    "# path | function | sites | class | durable rename | what it writes\n",
    "crates/x/src/dump.rs | guarded | 1 | unsealed-tenant-data | none | a dump, refused in a sealed store by `refuse_sealed`; the step that seals it is a later one\n",
    "crates/x/src/dump.rs | unnamed | 1 | unsealed-tenant-data | none | a dump; the step that seals it is a later one\n",
    "crates/x/src/dump.rs | late | 1 | unsealed-tenant-data | none | a dump, refused by `refuse_sealed`; the step that seals it is a later one\n",
    "crates/x/src/dump.rs | ignores | 1 | unsealed-tenant-data | none | a dump, refused by `refuse_sealed`; the step that seals it is a later one\n",
    "crates/x/src/dump.rs | undefined | 1 | unsealed-tenant-data | none | a dump, refused by `refuse_missing`; the step that seals it is a later one\n",
);

/// The source the release rule's fixture register describes.
const UNRELEASED_SOURCE_FIXTURE: &str = "fn refuse_sealed(d: &Path) -> io::Result<()> {
    Ok(())
}

fn guarded(d: &Path) -> io::Result<()> {
    refuse_sealed(d)?;
    std::fs::File::create(d.join(\"x\"))?;
    Ok(())
}

fn unnamed(d: &Path) -> io::Result<()> {
    refuse_sealed(d)?;
    std::fs::File::create(d.join(\"x\"))?;
    Ok(())
}

fn late(d: &Path) -> io::Result<()> {
    std::fs::File::create(d.join(\"x\"))?;
    refuse_sealed(d)
}

fn ignores(d: &Path) -> io::Result<()> {
    // refuse_sealed(d)?; once stood here
    std::fs::File::create(d.join(\"x\"))?;
    Ok(())
}

fn undefined(d: &Path) -> io::Result<()> {
    refuse_missing(d)?;
    std::fs::File::create(d.join(\"x\"))?;
    Ok(())
}
";

/// The refusal an `unsealed-tenant-data` register entry names: the first
/// identifier in backquotes in its `what` column that begins `refuse`.
fn named_refusal(what: &str) -> Option<String> {
    what.split('`')
        .skip(1)
        .step_by(2)
        .find(|w| w.starts_with("refuse") && w.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .map(str::to_string)
}

/// `(line, path, function, why)` of every `unsealed-tenant-data` writer in
/// `register` that does not refuse before it writes: it names no refusal,
/// its file (read through `source_of`) does not define the one it names, or
/// its function does not call it before its first file-writing site.
fn unreleased_writers(register: &str, source_of: &dyn Fn(&str) -> Option<String>) -> Vec<(usize, String, String, String)> {
    let mut out = Vec::new();
    for RegisterEntry { line: n, path, func, what, .. } in
        register_entries(register).flatten().filter(|e| e.class == "unsealed-tenant-data")
    {
        let mut refuse = |why: String| out.push((n, path.to_string(), func.to_string(), why));
        let Some(refusal) = named_refusal(what) else {
            refuse("its entry names no refusal".into());
            continue;
        };
        let Some(text) = source_of(path) else {
            refuse(format!("its file could not be read to find `{refusal}`"));
            continue;
        };
        let code: Vec<(usize, String)> = non_test_lines(&text)
            .into_iter()
            .map(|(n, l)| (n, blank_literals(l)))
            .filter(|(_, l)| !l.trim_start().starts_with("//"))
            .collect();
        if !code.iter().any(|(_, l)| fn_name(l.trim()).as_deref() == Some(refusal.as_str())) {
            refuse(format!("its file defines no `{refusal}`, the refusal its entry names"));
            continue;
        }
        let Some(first_write) = scan_sites(&text)
            .into_iter()
            .filter(|s| s.func == func && s.kind != SiteKind::DirectorySync)
            .map(|s| (s.func_line, s.line))
            .min_by_key(|(_, l)| *l)
        else {
            refuse("its function writes no file".into());
            continue;
        };
        let call = format!("{refusal}(");
        let called = code
            .iter()
            .filter(|(n, _)| *n > first_write.0 && *n < first_write.1)
            .any(|(_, l)| l.contains(&call));
        if !called {
            refuse(format!("does not call `{refusal}` before it writes"));
        }
    }
    out
}

// ─── The change feed ships envelopes ────────────────────────────────────────

/// Where the store's log feed is defined.
const FEED_FILE: &str = "crates/engram-store/src/lib.rs";

/// The feed's functions: each hands out what the log holds.
const FEED_FNS: &[&str] = &["log_tail", "log_range_of", "log_range_of_unreleased", "log_entry_parts"];

/// What opens a value.
const OPENERS: &[&str] = &[
    "open_value(",
    "opener(",
    "log_entry_opened(",
    "open_bound(",
    "open_into(",
    "open_sidecar(",
    "into_exposed(",
    ".expose(",
];

/// The feed's raw value: a consumer takes the key body from it, never the
/// value.
const RAW_PARTS: &str = "log_entry_parts(";

/// The change feed ships envelopes, a key id and a plaintext routing header,
/// and opens nothing; a consumer opens a value only through the key view.
/// See the module documentation. It proves itself on a fixture first.
fn change_feed_ships_envelopes(root: &Path, findings: &mut Vec<String>) -> String {
    const FEED_FIXTURE: &str = "pub fn log_tail(&self, from: u64) -> Vec<Entry> {
    self.log.tail(from).to_vec()
}

pub fn log_range_of(&self, p: &KeyPrefix) -> Vec<Entry> {
    let ar = self.at_rest();
    self.log.range(p).map(|e| ar.open_value(&e.key, &e.payload)).collect()
}
";
    const CONSUMER_FIXTURE: &str = "fn changes(g: &Graph, e: &Entry) -> Result<(), GraphError> {
    let (body, _) = Store::log_entry_parts(e)?;
    let (key, value) = Store::log_entry_parts(e)?;
    let opened = g.store.log_entry_opened(e)?;
    Ok(())
}
";
    let feed_found = feed_bodies_that_open(FEED_FIXTURE);
    let raw_found = raw_value_uses(CONSUMER_FIXTURE);
    let fixture_ok = feed_found == [("log_range_of".to_string(), 7)] && raw_found == [3];
    if !fixture_ok {
        findings.push(format!(
            "the change-feed rule found {feed_found:?} and {raw_found:?} in its fixtures, where `log_range_of` \
             opens a value on line 7 and a consumer takes a raw value on line 3: it would certify nothing"
        ));
    }
    let Ok(feed) = fs::read_to_string(root.join(FEED_FILE)) else {
        findings.push(format!("{FEED_FILE} could not be read: the change-feed rule checked nothing"));
        return "change feed: NOT checked".into();
    };
    for (func, line) in feed_bodies_that_open(&feed) {
        findings.push(format!(
            "THE CHANGE FEED OPENS A VALUE: {FEED_FILE}:{line} `{func}` hands out the log's entries and opens a \
             value on the way. The feed ships envelopes with their key id and a plaintext routing header; a \
             consumer opens through the key view (Store::log_entry_opened)"
        ));
    }
    let defined: Vec<&str> = FEED_FNS
        .iter()
        .copied()
        .filter(|f| non_test_lines(&feed).iter().any(|(_, l)| fn_name(blank_literals(l).trim()).as_deref() == Some(*f)))
        .collect();
    if defined.len() != FEED_FNS.len() {
        findings.push(format!(
            "{FEED_FILE} defines {defined:?} of the feed's functions {FEED_FNS:?}: the rule is checking a feed that \
             moved"
        ));
    }
    let mut files = Vec::new();
    crate::rust_files(&root.join("crates"), &mut files);
    let (mut scanned, mut consumers) = (0usize, 0usize);
    for f in &files {
        let rel = rel(root, f);
        if !rel.contains("/src/") || UNSCANNED.iter().any(|u| rel.starts_with(u)) {
            continue;
        }
        let Ok(text) = fs::read_to_string(f) else {
            continue;
        };
        scanned += 1;
        if text.contains(RAW_PARTS) && rel != FEED_FILE {
            consumers += 1;
        }
        for line in raw_value_uses(&text) {
            findings.push(format!(
                "A CHANGE-FEED VALUE TAKEN RAW: {rel}:{line} binds the value `log_entry_parts` hands out — a \
                 tenant's envelope in a sealed store, its plaintext in another — where the key view is not asked. \
                 Take the key body only (`(body, _)`), and open a value through Store::log_entry_opened"
            ));
        }
    }
    format!(
        "change feed: {} feed function(s) open nothing, {consumers} consumer file(s) of the raw parts across \
         {scanned} source files take no raw value (fixture {})",
        defined.len(),
        if fixture_ok { "found" } else { "NOT found" }
    )
}

/// `(function, line)` of every line of a [`FEED_FNS`] body in `text`'s
/// non-test code that opens a value ([`OPENERS`]).
fn feed_bodies_that_open(text: &str) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    let mut inside: Option<(String, i64)> = None;
    let mut depth: i64 = 0;
    for (n, raw) in non_test_lines(text) {
        let code = blank_literals(raw);
        let t = code.trim();
        if inside.is_none() {
            if let Some(name) = fn_name(t).filter(|f| FEED_FNS.contains(&f.as_str())) {
                inside = Some((name, depth));
            }
        }
        if let Some((name, _)) = &inside {
            if !t.starts_with("//") && OPENERS.iter().any(|o| code.contains(o)) {
                out.push((name.clone(), n));
            }
        }
        depth += code.matches('{').count() as i64 - code.matches('}').count() as i64;
        if let Some((_, at)) = &inside {
            if depth <= *at && t.contains('}') {
                inside = None;
            }
        }
    }
    out
}

/// The line of every non-test call of `log_entry_parts` in `text` that binds
/// the value it hands out: the pattern before it does not take the value as
/// `_`.
fn raw_value_uses(text: &str) -> Vec<usize> {
    non_test_lines(text)
        .into_iter()
        .filter_map(|(n, raw)| {
            let code = blank_literals(raw);
            let at = code.find(RAW_PARTS)?;
            let before = &code[..at];
            let t = code.trim();
            if t.starts_with("//") || fn_name(t).is_some() || before.replace(' ', "").contains(",_)") {
                return None;
            }
            Some(n)
        })
        .collect()
}

/// The retrieval-structure rule's fixture: a register in which one writer —
/// a new HNSW sidecar, on line 3 — claims `shape-only` without a review.
/// The reviewed derived sidecar and a posting-list sidecar classified
/// `store-values` must pass.
const SHAPE_ONLY_FIXTURE: &str = concat!(
    "# path | function | sites | class | durable rename | what it writes\n",
    "crates/engram-graph/src/derived_sidecar.rs | create | 1 | shape-only | none | a derived sidecar: adjacency and label membership\n",
    "crates/engram-store/src/hnsw.rs | persist | 1 | shape-only | none | an HNSW sidecar: each vector's neighbour ids, and no value\n",
    "crates/engram-store/src/postings.rs | write_postings | 1 | store-values | none | a posting-list sidecar, sealed per record\n",
    "#crates/engram-store/src/trigram.rs | persist | 1 | shape-only | none | a comment is no entry\n",
);

/// The durable-rename rule's fixture: functions that publish by rename or
/// link. `publishes` syncs the directory after its rename and passes;
/// `forgets` (line 7) never syncs, and `syncs_too_soon` (line 12) syncs before
/// its link, so both are caught. A rename in a comment is no site.
const DURABLE_RENAME_FIXTURE: &str = "fn publishes(tmp: &Path, path: &Path) -> io::Result<()> {
    std::fs::rename(tmp, path)?;
    engram_log::sync_parent_dir(path)
}

fn forgets(tmp: &Path, path: &Path) -> io::Result<()> {
    std::fs::rename(tmp, path)
}

fn syncs_too_soon(tmp: &Path, path: &Path) -> io::Result<()> {
    engram_log::sync_parent_dir(path)?;
    std::fs::hard_link(tmp, path)
}

fn in_prose(path: &Path) -> io::Result<()> {
    // std::fs::rename(tmp, path) once stood here.
    engram_log::sync_parent_dir(path)
}
";

/// `(line, path, function)` of every writer `register` classifies
/// `shape-only` that is not on [`SHAPE_ONLY_REVIEWED`]. A line that is not
/// the register's columns is the register loop's finding, not this rule's.
fn unreviewed_shape_only(register: &str) -> Vec<(usize, String, String)> {
    register_entries(register)
        .flatten()
        .filter(|e| e.class == "shape-only")
        .filter(|e| !SHAPE_ONLY_REVIEWED.iter().any(|(p, f, _)| *p == e.path && *f == e.func))
        .map(|e| (e.line, e.path.to_string(), e.func.to_string()))
        .collect()
}

/// `(enclosing function, line)` of every file-writing call outside test code.
fn writer_sites(text: &str) -> Vec<(String, usize)> {
    scan_sites(text)
        .into_iter()
        .filter(|s| s.kind != SiteKind::DirectorySync)
        .map(|s| (s.func, s.line))
        .collect()
}

/// `(enclosing function, line)` of every rename or link outside test code
/// that no directory sync follows in the same function: a name a power loss
/// can take back after the call that made it returned (remediation plan
/// M18). The sync must come AFTER the last rename — one before it makes
/// durable a directory the rename has not changed yet.
fn unsynced_renames(text: &str) -> Vec<(String, usize)> {
    let sites = scan_sites(text);
    sites
        .iter()
        .filter(|s| s.kind == SiteKind::Rename)
        .filter(|r| {
            !sites.iter().any(|s| {
                s.kind == SiteKind::DirectorySync && s.func_line == r.func_line && s.line > r.line
            })
        })
        .map(|r| (r.func.clone(), r.line))
        .collect()
}

/// What a line of non-test code does to a file, as the register sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SiteKind {
    /// Creates or writes a file.
    Write,
    /// Publishes one under a name: a rename or a link (also a writer).
    Rename,
    /// Makes the renames in a directory durable.
    DirectorySync,
}

/// One file-touching line: the function it is in (by name, and by the line
/// that declares it, so two functions of one name in a file stay apart).
struct Site {
    func: String,
    func_line: usize,
    line: usize,
    kind: SiteKind,
}

/// Every file-touching line outside test code.
///
/// Test code is `#[cfg(test)]` items — modules and functions — skipped by
/// brace depth. Strings, character literals and line comments are blanked
/// before braces are counted, which is enough for this tree; the counts the
/// gate prints are the check that it stays enough.
fn scan_sites(text: &str) -> Vec<Site> {
    let mut out = Vec::new();
    let mut func_line = 0usize;
    let mut depth: i64 = 0;
    let mut skip_until: Option<i64> = None;
    let mut pending_cfg_test = false;
    let mut func = String::from("(file scope)");
    for (n, raw) in text.lines().enumerate() {
        let code = blank_literals(raw);
        let t = code.trim();
        let opens = code.matches('{').count() as i64;
        let closes = code.matches('}').count() as i64;

        if let Some(d) = skip_until {
            depth += opens - closes;
            if depth <= d {
                skip_until = None;
            }
            continue;
        }
        if t == "#[cfg(test)]" {
            pending_cfg_test = true;
            continue;
        }
        if pending_cfg_test {
            if t.starts_with("#[") || t.is_empty() {
                continue;
            }
            pending_cfg_test = false;
            if opens > closes {
                skip_until = Some(depth);
                depth += opens - closes;
                continue;
            }
            // A one-line item (`#[cfg(test)] use …;`): nothing to skip.
            depth += opens - closes;
            continue;
        }
        if let Some(name) = fn_name(t) {
            func = name;
            func_line = n + 1;
        }
        let kind = if t.starts_with("//") {
            None
        } else if RENAMES.iter().any(|w| code.contains(w)) {
            Some(SiteKind::Rename)
        } else if WRITERS.iter().any(|w| code.contains(w)) {
            Some(SiteKind::Write)
        } else if code.contains(DIRECTORY_SYNC) && fn_name(t).is_none() {
            Some(SiteKind::DirectorySync)
        } else {
            None
        };
        if let Some(kind) = kind {
            out.push(Site {
                func: func.clone(),
                func_line,
                line: n + 1,
                kind,
            });
        }
        depth += opens - closes;
    }
    out
}

/// The function a line declares, if it declares one.
fn fn_name(t: &str) -> Option<String> {
    let mut rest = t;
    for kw in ["pub(crate) ", "pub(super) ", "pub ", "const ", "async ", "unsafe ", "extern \"C\" "] {
        if let Some(r) = rest.strip_prefix(kw) {
            rest = r;
        }
    }
    let rest = rest.strip_prefix("fn ")?;
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    (!name.is_empty()).then_some(name)
}

/// The line with string and character literals and any `//` comment replaced
/// by spaces, so their braces and text are not counted as code.
fn blank_literals(line: &str) -> String {
    let b = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'/' && b.get(i + 1) == Some(&b'/') {
            break;
        }
        if c == b'"' {
            out.push('"');
            i += 1;
            while i < b.len() && b[i] != b'"' {
                if b[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            out.push('"');
            i += 1;
            continue;
        }
        // A character literal: 'x' or '\x'. A lifetime ('a) has no closing
        // quote two or three bytes on, and is left alone.
        if c == b'\'' {
            if b.get(i + 2) == Some(&b'\'') {
                out.push_str("' '");
                i += 3;
                continue;
            }
            if b.get(i + 1) == Some(&b'\\') && b.get(i + 3) == Some(&b'\'') {
                out.push_str("' '");
                i += 4;
                continue;
            }
        }
        out.push(c as char);
        i += 1;
    }
    out
}

fn rel(root: &Path, f: &Path) -> String {
    f.strip_prefix(root)
        .unwrap_or(f)
        .to_string_lossy()
        .replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Gate G9's type rule on its fixture: a `ClientText` formatted raw —
    /// its raw text, taken by `.as_raw()` or mapped by `ClientText::as_raw`,
    /// a copy of it, a typed binding or field formatted bare — is found, and
    /// one formatted through `escaped()`, or whose raw text is
    /// `escape_for_log`'s argument, is not.
    #[test]
    fn a_client_text_formatted_outside_the_escaping_helper_is_refused() {
        assert_eq!(client_text_formats(CLIENT_TEXT_FIXTURE), CLIENT_TEXT_FIXTURE_SITES);
    }

    /// Remediation plan M18's rule on its fixture: a rename no directory sync
    /// follows, and a link synced before it is made, are caught; a rename in
    /// a comment is no site.
    #[test]
    fn a_rename_no_directory_sync_follows_is_caught() {
        assert_eq!(
            unsynced_renames(DURABLE_RENAME_FIXTURE),
            vec![("forgets".to_string(), 7), ("syncs_too_soon".to_string(), 12)]
        );
    }

    /// The sealing-step rule on its fixture, and on the register as it is: an
    /// unsealed-tenant-data entry that names no step that seals it is refused,
    /// one that names it passes, and a writer of another class is free of the
    /// rule.
    #[test]
    fn an_unsealed_writer_that_names_no_sealing_step_is_refused() {
        assert_eq!(unnamed_sealing_steps(SEALING_STEP_FIXTURE), vec![3, 4]);
        let register = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("file-writers.txt"))
            .expect("xtask/file-writers.txt");
        assert_eq!(unnamed_sealing_steps(&register), Vec::<usize>::new(), "the register as it stands passes");
        assert!(
            register_entries(&register).flatten().any(|e| e.class == "unsealed-tenant-data"),
            "the register has unsealed-tenant-data writers for the rule to hold"
        );
        let last = register.lines().count();
        let added = format!(
            "{register}crates/engram-server/src/dump.rs | dump | 1 | unsealed-tenant-data | none | a dump, refused by `refuse_sealed`\n"
        );
        assert_eq!(unnamed_sealing_steps(&added), vec![last + 1]);
    }

    #[test]
    fn an_unsealed_writer_that_does_not_refuse_before_it_writes_is_refused() {
        let found: Vec<usize> = unreleased_writers(UNRELEASED_REGISTER_FIXTURE, &|path| {
            (path == "crates/x/src/dump.rs").then(|| UNRELEASED_SOURCE_FIXTURE.to_string())
        })
        .into_iter()
        .map(|(n, ..)| n)
        .collect();
        assert_eq!(found, vec![3, 4, 5, 6]);
    }

    /// Remediation plan NEW-6's gate on its fixture: a new sidecar writer that
    /// claims `shape-only` is refused by name, the reviewed derived sidecar is
    /// not, and a retrieval sidecar classified `store-values` is not.
    #[test]
    fn a_new_shape_only_sidecar_writer_is_refused() {
        assert_eq!(
            unreviewed_shape_only(SHAPE_ONLY_FIXTURE),
            vec![(3, "crates/engram-store/src/hnsw.rs".to_string(), "persist".to_string())]
        );
    }

    /// The register itself, with an unreviewed `shape-only` writer added: the
    /// rule reads the register as it is, whatever its columns are now — a
    /// column added to the register once left the rule matching no entry,
    /// while its fixture, still in the old shape, kept passing.
    #[test]
    fn a_shape_only_writer_added_to_the_real_register_is_refused() {
        let register = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("file-writers.txt"))
            .expect("xtask/file-writers.txt");
        assert_eq!(unreviewed_shape_only(&register), vec![], "the register as it stands passes");
        let last = register.lines().count();
        let added = format!(
            "{register}crates/engram-store/src/hnsw.rs | persist | 1 | shape-only | none | an HNSW sidecar, unreviewed\n"
        );
        assert_eq!(
            unreviewed_shape_only(&added),
            vec![(last + 1, "crates/engram-store/src/hnsw.rs".to_string(), "persist".to_string())]
        );
        let entries: Vec<_> = register_entries(&register).collect();
        assert!(entries.len() > 20, "the register has its entries: {}", entries.len());
        assert!(
            entries.iter().all(Result::is_ok),
            "every entry of the register has the columns every rule reads"
        );
    }

    /// The misroute hook's fence.
    fn misroute_fence() -> &'static Fence {
        FENCES
            .iter()
            .find(|f| f.feature == "misroute-for-test")
            .expect("the misroute hook is fenced")
    }

    /// The hook as `engram-graph` defines it: behind its feature.
    const GATED_HOOK: &str = "impl Graph {
    /// Points this graph's rows at another namespace's.
    #[cfg(any(test, feature = \"misroute-for-test\"))]
    #[doc(hidden)]
    pub fn misroute_for_test(&mut self, realm: Realm, ns: Namespace) {}
}
";

    /// The root manifest that inherits nothing, and a member manifest that
    /// enables the feature where only a harness may.
    const ROOT_CLEAN: &str = "[workspace]
members = [\"crates/engram-graph\", \"crates/engram-sim\"]

[workspace.dependencies]
engram-graph = { path = \"crates/engram-graph\" }
";

    /// A workspace tree in the scratch directory: the root manifest,
    /// engram-graph declaring the feature and defining the hook as `hook`
    /// has it, and engram-sim enabling it.
    fn fence_tree(name: &str, root_manifest: &str, hook: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("engram-xtask-fence-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let graph = root.join("crates").join("engram-graph");
        let sim = root.join("crates").join("engram-sim");
        fs::create_dir_all(graph.join("src")).expect("dir");
        fs::create_dir_all(sim.join("src")).expect("dir");
        fs::write(root.join("Cargo.toml"), root_manifest).expect("root manifest");
        fs::write(
            graph.join("Cargo.toml"),
            "[package]\nname = \"engram-graph\"\n\n[features]\nmisroute-for-test = []\n",
        )
        .expect("graph manifest");
        fs::write(graph.join("src").join("lib.rs"), hook).expect("graph source");
        fs::write(
            sim.join("Cargo.toml"),
            "[package]\nname = \"engram-sim\"\n\n[dependencies]\n\
             engram-graph = { workspace = true, features = [\"misroute-for-test\"] }\n",
        )
        .expect("sim manifest");
        fs::write(sim.join("src").join("lib.rs"), "pub fn sweep() {}\n").expect("sim source");
        root
    }

    fn fence_findings(name: &str, root_manifest: &str, hook: &str) -> Vec<String> {
        let root = fence_tree(name, root_manifest, hook);
        let mut findings = Vec::new();
        one_fence(&root, misroute_fence(), &mut findings);
        let _ = fs::remove_dir_all(&root);
        findings
    }

    /// The fence on a clean tree finds nothing, so what the cases below find
    /// is theirs.
    #[test]
    fn a_fence_passes_a_tree_that_holds_its_feature_to_the_harness() {
        assert_eq!(fence_findings("clean", ROOT_CLEAN, GATED_HOOK), Vec::<String>::new());
    }

    /// A feature named in the workspace root's `[workspace.dependencies]`
    /// is enabled for every member that inherits the dependency — the server
    /// among them — so the root manifest is held to the fence as a member's
    /// is.
    #[test]
    fn a_fence_is_refused_where_the_workspace_root_enables_it() {
        let root = ROOT_CLEAN.replace(
            "engram-graph = { path = \"crates/engram-graph\" }",
            "engram-graph = { path = \"crates/engram-graph\", features = [\"misroute-for-test\"] }",
        );
        let found = fence_findings("root", &root, GATED_HOOK);
        assert!(
            found
                .iter()
                .any(|f| f.contains("workspace root") && f.contains("[workspace.dependencies]") && f.contains("misroute-for-test")),
            "the root manifest enabled the hook for every member, and the fence found {found:?}"
        );
    }

    /// Pair 6's violation fails with the hook's name whether the hook is
    /// gated, renamed or gone; so the fence proves the hook is there, behind
    /// its feature, or that failure certifies nothing.
    #[test]
    fn a_fenced_item_defined_without_its_gate_or_under_another_name_is_refused() {
        let ungated = GATED_HOOK.replace("    #[cfg(any(test, feature = \"misroute-for-test\"))]\n", "");
        let found = fence_findings("ungated", ROOT_CLEAN, &ungated);
        assert!(
            found.iter().any(|f| f.contains("misroute_for_test") && f.contains("not behind")),
            "the hook was defined with no gate, and the fence found {found:?}"
        );
        let renamed = ungated.replace("fn misroute_for_test", "fn point_rows_at");
        let found = fence_findings("renamed", ROOT_CLEAN, &renamed);
        assert!(
            found.iter().any(|f| f.contains("misroute_for_test") && f.contains("no longer defines")),
            "the hook was renamed out of the gate's sight, and the fence found {found:?}"
        );
        let under_another_feature = GATED_HOOK.replace("feature = \"misroute-for-test\"", "feature = \"serving\"");
        let found = fence_findings("other-feature", ROOT_CLEAN, &under_another_feature);
        assert!(
            found.iter().any(|f| f.contains("not behind")),
            "the hook was gated on another feature, and the fence found {found:?}"
        );
    }

    /// What turns the databases on is a test's alone: a harness that enables
    /// it, the simulation too, is refused as a crate that serves is, since a
    /// build of the whole workspace has every harness's features. A tree where
    /// no test enables it is refused as well: the scan found nothing.
    #[test]
    fn what_turns_the_databases_on_is_no_harness_s() {
        let fence = FENCES.iter().find(|f| f.feature == "databases-for-test").expect("the databases are fenced");
        let found = |name: &str, table: &str, enabled_by: &str| {
            let root = std::env::temp_dir().join(format!("engram-xtask-databases-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            let depends = format!("[{table}]\nengram-bolt = {{ workspace = true, features = [\"databases-for-test\"] }}\n");
            for (path, text) in [
                ("Cargo.toml".to_string(), "[workspace]\nmembers = [\"crates/*\"]\n".to_string()),
                (
                    "crates/engram-bolt/Cargo.toml".to_string(),
                    "[package]\nname = \"engram-bolt\"\n\n[features]\ndatabases-for-test = []\n".to_string(),
                ),
                (
                    fence.defined_in.to_string(),
                    format!("#[cfg(any(test, feature = \"databases-for-test\"))]\n{}on: bool) {{}}\n", fence.definition),
                ),
                (format!("crates/{enabled_by}/Cargo.toml"), format!("[package]\nname = \"{enabled_by}\"\n\n{depends}")),
            ] {
                let p = root.join(path);
                fs::create_dir_all(p.parent().expect("a parent")).expect("dir");
                fs::write(&p, text).expect("fixture file");
            }
            let mut found = Vec::new();
            one_fence(&root, fence, &mut found);
            let _ = fs::remove_dir_all(&root);
            found
        };
        for by in ["engram-sim", "engram-bench", "engram-server"] {
            assert!(
                found("built", "dependencies", by).iter().any(|f| f.starts_with(&format!("{by} enables `databases-for-test`"))),
                "a build of {by} has what turns the databases on, and passed"
            );
        }
        assert_eq!(found("tests", "dev-dependencies", "engram-server"), Vec::<String>::new());
    }

    /// The fences that hold the schema-declare hook.
    fn declare_hook_fences() -> Vec<&'static Fence> {
        FENCES
            .iter()
            .filter(|f| f.item == "set_schema_declare_hook_for_test")
            .collect()
    }

    /// What the schema-declare hook's fences find in a tree holding the hook
    /// as the tree does — engram-graph declaring `race-hooks-for-test` and
    /// defining the hook behind it in `schema.rs`, engram-sim enabling the
    /// feature, engram-server taking it for its tests — with `admin` as
    /// engram-server's `src/admin.rs`.
    fn declare_hook_findings(name: &str, admin: &str) -> Vec<String> {
        let root = std::env::temp_dir().join(format!("engram-xtask-declare-hook-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let files = [
            ("Cargo.toml", "[workspace]\nmembers = [\"crates/*\"]\n"),
            (
                "crates/engram-graph/Cargo.toml",
                "[package]\nname = \"engram-graph\"\n\n[features]\nrace-hooks-for-test = []\n",
            ),
            (
                "crates/engram-graph/src/schema.rs",
                "impl Graph {\n    /// Runs a step inside the next declaration.\n    \
                 #[cfg(any(test, feature = \"race-hooks-for-test\"))]\n    #[doc(hidden)]\n    \
                 pub fn set_schema_declare_hook_for_test(&self, hook: Option<Hook>) {}\n}\n",
            ),
            (
                "crates/engram-sim/Cargo.toml",
                "[package]\nname = \"engram-sim\"\n\n[dependencies]\n\
                 engram-graph = { workspace = true, features = [\"race-hooks-for-test\"] }\n",
            ),
            ("crates/engram-sim/src/lib.rs", "pub fn sweep() {}\n"),
            (
                "crates/engram-server/Cargo.toml",
                "[package]\nname = \"engram-server\"\n\n[dependencies]\nengram-graph = { workspace = true }\n\n\
                 [dev-dependencies]\nengram-graph = { workspace = true, features = [\"race-hooks-for-test\"] }\n",
            ),
            ("crates/engram-server/src/admin.rs", admin),
        ];
        for (path, text) in files {
            let p = root.join(path);
            fs::create_dir_all(p.parent().expect("a parent")).expect("dir");
            fs::write(&p, text).expect("fixture file");
        }
        let mut findings = Vec::new();
        for fence in declare_hook_fences() {
            one_fence(&root, fence, &mut findings);
        }
        let _ = fs::remove_dir_all(&root);
        findings
    }

    /// The hook runs a caller's step inside a declaration of an index or a
    /// constraint, between its look for an encrypted property and its write
    /// (the NEW-7 review): a serving crate's code that names it — at file
    /// scope, after a test module has closed, or behind `cfg(not(test))` —
    /// is refused by name.
    #[test]
    fn a_fence_refuses_a_schema_declare_hook_named_outside_a_test() {
        let cases = [
            ("file-scope", "pub fn declare(g: &Graph) {\n    g.set_schema_declare_hook_for_test(None);\n}\n"),
            (
                "after-tests",
                "#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {}\n}\n\n\
                 pub fn declare(g: &Graph) {\n    g.set_schema_declare_hook_for_test(None);\n}\n",
            ),
            (
                "not-test",
                "#[cfg(not(test))]\npub fn declare(g: &Graph) {\n    g.set_schema_declare_hook_for_test(None);\n}\n",
            ),
        ];
        for (name, admin) in cases {
            let found = declare_hook_findings(name, admin);
            assert!(
                found
                    .iter()
                    .any(|f| f.starts_with("crates/engram-server/src/admin.rs names `set_schema_declare_hook_for_test`")),
                "{name}: a serving crate's code named the schema-declare hook, and the fence found {found:?}"
            );
        }
    }

    /// The positive control: engram-server's unit tests arm the hook from
    /// `src/admin.rs`'s `#[cfg(test)]` module, which a serving build never
    /// compiles, so the fence passes them, and still holds the hook — the
    /// same tree with the call outside the module is refused above.
    #[test]
    fn a_fence_passes_a_hook_named_inside_a_src_files_test_module() {
        assert!(
            !declare_hook_fences().is_empty(),
            "no fence holds set_schema_declare_hook_for_test, so a pass would check nothing"
        );
        let admin = "pub fn serve() {}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n\n    \
                     /// A declaration waits.\n    #[test]\n    fn a_declaration_waits() {\n        \
                     let g = graph();\n        g.set_schema_declare_hook_for_test(Some(Arc::new(|_| {})));\n    }\n}\n";
        assert_eq!(
            declare_hook_findings("test-module", admin),
            Vec::<String>::new(),
            "the hook named only in a src file's test module was refused"
        );
    }

    /// What the hook scan finds in a tree of `files` in the scratch
    /// directory: each a path from the root and its text.
    fn hook_findings(name: &str, files: &[(&str, &str)]) -> Vec<String> {
        reviewed_hook_findings(name, files, &[])
    }

    /// [`hook_findings`], with `reports` as the reviewed reports.
    fn reviewed_hook_findings(name: &str, files: &[(&str, &str)], reports: &[(&str, &str, &str)]) -> Vec<String> {
        let root = std::env::temp_dir().join(format!("engram-xtask-hooks-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for (path, text) in files {
            let p = root.join(path);
            fs::create_dir_all(p.parent().expect("a parent")).expect("dir");
            fs::write(&p, text).expect("fixture file");
        }
        let mut found = Vec::new();
        every_test_item_is_fenced_under(&root, reports, &mut found);
        let _ = fs::remove_dir_all(&root);
        found
    }

    /// The MERGE race hook where its fence says it is defined: the hook every
    /// fixture below holds, so a pass is not a scan that found nothing.
    const FENCED_HOOK: (&str, &str) = (
        "crates/engram-graph/src/lib.rs",
        "impl Graph {\n    /// Runs a step inside the next MERGE.\n    #[doc(hidden)]\n    \
         #[cfg(any(test, feature = \"race-hooks-for-test\"))]\n    \
         pub fn set_merge_race_hook_for_test(&self, hook: Option<MergeRaceHook>) {}\n}\n",
    );

    /// A hook no fence holds, gated or not, in an engine crate or a serving
    /// one, is refused by name and line: the fence holds the hooks it lists,
    /// and a hook nobody listed is in every build however its definition is
    /// gated, since nothing checks that gate (ledger L-1521). A fenced hook
    /// defined somewhere its fence does not look is refused the same way.
    #[test]
    fn a_hook_no_fence_holds_is_refused_by_name() {
        let gated = "/// Runs a step inside the next publish.\n#[doc(hidden)]\n\
                     #[cfg(any(test, feature = \"race-hooks-for-test\"))]\n\
                     pub fn set_publish_race_hook_for_test(hook: Option<Hook>) {}\n";
        let ungated = "/// Runs a step inside the next publish.\n#[doc(hidden)]\n\
                       pub fn set_publish_race_hook_for_test(hook: Option<Hook>) {}\n";
        let cases = [
            ("gated", "crates/engram-graph/src/publish.rs", gated, 4),
            ("ungated", "crates/engram-graph/src/publish.rs", ungated, 3),
            ("serving", "crates/engram-server/src/admin.rs", gated, 4),
        ];
        for (name, path, text, line) in cases {
            let found = hook_findings(name, &[FENCED_HOOK, (path, text)]);
            let said = format!("{path}:{line} defines `set_publish_race_hook_for_test`");
            assert!(
                found.len() == 1 && found[0].starts_with(&said),
                "{name}: a hook no fence holds was defined, and the scan found {found:?}"
            );
        }
        let moved = ("crates/engram-graph/src/cdc.rs", FENCED_HOOK.1);
        let found = hook_findings("moved", &[moved]);
        assert!(
            found.len() == 1 && found[0].starts_with("crates/engram-graph/src/cdc.rs:5 defines `set_merge_race_hook_for_test`"),
            "a fenced hook was defined where its fence does not look, and the scan found {found:?}"
        );
    }

    /// A test's item that is not a hook — a `pub fn …_for_test` that changes
    /// how the engine works or builds what no statement asked for — is refused
    /// by name and line where no fence holds it and no review reads it as a
    /// report (ledger L-1674): the scan saw only `_hook_for_test`, so a fold's
    /// step size cut for a test, or a hook named otherwise, was in every
    /// build that serves.
    #[test]
    fn a_test_item_no_fence_holds_and_no_review_reads_is_refused_by_name() {
        let item = "impl Graph {\n    /// Entries per fold step, cut small for a test.\n    #[doc(hidden)]\n    \
                    pub fn cut_fold_steps_for_test(&self, n: usize) {}\n}\n";
        let found = hook_findings("item", &[FENCED_HOOK, ("crates/engram-graph/src/fold.rs", item)]);
        assert!(
            found.len() == 1 && found[0].starts_with("crates/engram-graph/src/fold.rs:4 defines `cut_fold_steps_for_test`"),
            "a test's item no fence holds was defined in every build, and the scan found {found:?}"
        );
    }

    /// A report the review reads as reading only passes where the review says
    /// it is defined, and is refused anywhere else; a review entry no
    /// definition holds, and one naming a hook, are refused, so the list
    /// cannot outlive what it reviewed or let a hook in (ledger L-1674).
    #[test]
    fn a_reviewed_report_passes_only_where_the_review_reads_it() {
        let report = "impl Graph {\n    /// How many labels the cache holds.\n    \
                      pub fn labels_cached_for_test(&self) -> usize { 0 }\n}\n";
        let reviewed: &[(&str, &str, &str)] =
            &[("crates/engram-graph/src/lib.rs", "labels_cached_for_test", "how many labels the cache holds")];
        let moved = reviewed_hook_findings(
            "reviewed-moved",
            &[FENCED_HOOK, ("crates/engram-graph/src/cache.rs", report)],
            reviewed,
        );
        assert!(
            moved.len() == 2
                && moved[0].starts_with("crates/engram-graph/src/cache.rs:3 defines `labels_cached_for_test`, a test's item")
                && moved[1].starts_with(
                    "REPORTS_FOR_TEST lists `labels_cached_for_test` in crates/engram-graph/src/lib.rs, which no longer"
                ),
            "a report moved away from where the review read it, and the scan found {moved:?}"
        );
        let both = format!("{}{report}", FENCED_HOOK.1);
        assert_eq!(
            reviewed_hook_findings("reviewed", &[("crates/engram-graph/src/lib.rs", &both)], reviewed),
            Vec::<String>::new(),
            "a report the review reads where it is defined was refused"
        );
        let hook: &[(&str, &str, &str)] =
            &[("crates/engram-graph/src/lib.rs", "set_merge_race_hook_for_test", "a hook reviewed as a report")];
        let found = reviewed_hook_findings("hook-reviewed", &[FENCED_HOOK], hook);
        assert!(
            found.len() == 1 && found[0].starts_with("REPORTS_FOR_TEST lists `set_merge_race_hook_for_test`, a hook"),
            "a hook reviewed as a report passed: {found:?}"
        );
    }

    /// The positive controls: a fenced hook where its fence looks passes, and
    /// so does a hook no serving build compiles — in a `#[cfg(test)]` module
    /// of a crate's source, in its `tests` directory, in a harness. A tree
    /// with no hook at all is refused: the scan would check nothing.
    #[test]
    fn a_hook_only_a_test_or_a_harness_defines_passes() {
        let in_module = "pub fn serve() {}\n\n#[cfg(test)]\nmod tests {\n    \
                         pub fn set_publish_race_hook_for_test(hook: Option<Hook>) {}\n}\n";
        let bare = "pub fn set_publish_race_hook_for_test(hook: Option<Hook>) {}\n";
        let cases = [
            ("module", "crates/engram-server/src/admin.rs", in_module),
            ("tests", "crates/engram-graph/tests/publish.rs", bare),
            ("harness", "crates/engram-sim/src/lib.rs", bare),
        ];
        for (name, path, text) in cases {
            assert_eq!(
                hook_findings(name, &[FENCED_HOOK, (path, text)]),
                Vec::<String>::new(),
                "{name}: a hook no serving build compiles was refused"
            );
        }
        let found = hook_findings("none", &[("crates/engram-graph/src/lib.rs", "pub fn serve() {}\n")]);
        assert!(
            found.iter().any(|f| f.starts_with("no crate defines a `pub fn …_hook_for_test`")),
            "a tree with no hook passed a scan that checked nothing: {found:?}"
        );
    }

    /// The tree as it stands: every hook a crate defines to run a caller's
    /// step inside the engine's work — inside a commit before its change-log
    /// entries are recorded, around a refresh pass and inside a range-index
    /// catch-up among them (ledger L-1521) — is held by a fence and defined
    /// behind its feature, so no build that serves holds one.
    #[test]
    fn every_hook_the_tree_defines_is_fenced_and_behind_its_feature() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("the repository root");
        let mut found = Vec::new();
        every_hook_is_fenced(root, &mut found);
        for fence in FENCES.iter().filter(|f| f.item.ends_with(TEST_ITEM_SUFFIX)) {
            one_fence(root, fence, &mut found);
        }
        assert_eq!(found, Vec::<String>::new(), "a test's item the tree defines is in a build that serves");
    }

    /// The checkpoint switch's entry in [`SWITCHES`].
    fn checkpoint_switch() -> &'static Switch {
        SWITCHES
            .iter()
            .find(|s| s.feature == "no-cancel-checkpoints")
            .expect("the checkpoint switch is held by the rule")
    }

    /// One edit of the switch fixture: the file, the text replaced in it, and
    /// what replaces it.
    type FixtureEdit = (&'static str, &'static str, &'static str);

    /// A workspace in the scratch directory holding the checkpoint switch as
    /// the tree does: engram-cypher declares it and compiles its checkpoints
    /// out behind it, engram-graph forwards it and gates its own checkpoint
    /// on it, engram-bench forwards it, engram-server depends on engram-graph
    /// as a serving crate does, and the cargo configuration and release
    /// workflow name none of it. Each of `edits` replaces `from` with `to` in
    /// one of the files (`""` names the root manifest); an empty `from` makes
    /// a file the fixture does not hold.
    fn switch_findings(name: &str, edits: &[FixtureEdit]) -> Vec<String> {
        let root = std::env::temp_dir().join(format!("engram-xtask-switch-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let mut files: Vec<(String, String)> = vec![
            (
                "Cargo.toml".into(),
                "[workspace]\nmembers = [\"crates/engram-cypher\", \"crates/engram-graph\", \
                 \"crates/engram-bench\", \"crates/engram-server\"]\n\n[workspace.dependencies]\n\
                 engram-graph = { path = \"crates/engram-graph\" }\n"
                    .into(),
            ),
            (
                "crates/engram-cypher/Cargo.toml".into(),
                "[package]\nname = \"engram-cypher\"\n\n[features]\n# Measurement only.\nno-cancel-checkpoints = []\n".into(),
            ),
            // The checkpoints compiled out behind the switch, and the const
            // that only reports it, as engram-cypher's does for the boot.
            (
                "crates/engram-cypher/src/cancel.rs".into(),
                "#[cfg(feature = \"no-cancel-checkpoints\")]\npub fn cancel_requested() -> bool { false }\n\n\
                 /// Whether this build compiled every checkpoint out.\n\
                 pub const CHECKPOINTS_COMPILED_OUT: bool = cfg!(feature = \"no-cancel-checkpoints\");\n"
                    .into(),
            ),
            (
                "crates/engram-graph/Cargo.toml".into(),
                "[package]\nname = \"engram-graph\"\n\n[features]\n\
                 no-cancel-checkpoints = [\"engram-cypher/no-cancel-checkpoints\"]\n\n[dependencies]\n\
                 engram-cypher = { path = \"../engram-cypher\" }\n"
                    .into(),
            ),
            (
                "crates/engram-graph/src/cancel.rs".into(),
                "#[cfg(feature = \"no-cancel-checkpoints\")]\npub fn check() -> Result<(), ()> { Ok(()) }\n".into(),
            ),
            (
                "crates/engram-graph/src/lib.rs".into(),
                "/// The switches the server's boot refuses.\n\
                 pub fn measurement_build() -> Vec<(&'static str, &'static str)> {\n    let mut on = Vec::new();\n    \
                 if engram_cypher::cancel::CHECKPOINTS_COMPILED_OUT {\n        \
                 on.push((\"no-cancel-checkpoints\", \"no statement can be stopped\"));\n    }\n    on\n}\n"
                    .into(),
            ),
            (
                "crates/engram-bench/Cargo.toml".into(),
                "[package]\nname = \"engram-bench\"\n\n[features]\n\
                 no-cancel-checkpoints = [\"engram-graph/no-cancel-checkpoints\"]\n\n[dependencies]\n\
                 engram-graph = { workspace = true }\n"
                    .into(),
            ),
            (
                "crates/engram-server/Cargo.toml".into(),
                "[package]\nname = \"engram-server\"\n\n[dependencies]\nengram-graph = { workspace = true }\n".into(),
            ),
            (".cargo/config.toml".into(), "[alias]\nxtask = \"run --quiet --package xtask --\"\n".into()),
            (
                ".github/workflows/release.yml".into(),
                "jobs:\n  build:\n    steps:\n      - run: cargo build --release --locked -p engram-server\n".into(),
            ),
        ];
        for &(file, from, to) in edits {
            let file = if file.is_empty() { "Cargo.toml" } else { file };
            match files.iter_mut().find(|(p, _)| p == file) {
                Some((_, text)) => {
                    assert!(!from.is_empty() && text.contains(from), "the fixture edit names text the fixture holds: {from}");
                    *text = text.replace(from, to);
                }
                None => {
                    assert!(from.is_empty(), "the fixture holds no {file} to edit");
                    files.push((file.to_string(), to.to_string()));
                }
            }
        }
        for (path, text) in &files {
            let p = root.join(path);
            fs::create_dir_all(p.parent().expect("a parent")).expect("dir");
            fs::write(&p, text).expect("fixture file");
        }
        let mut findings = Vec::new();
        one_switch(&root, checkpoint_switch(), &mut findings);
        let _ = fs::remove_dir_all(&root);
        findings
    }

    /// The checkpoint switch compiles every cancellation checkpoint out, so
    /// a statement nothing can stop — not its timeout, not a RESET, not its
    /// client going away — is what a serving build with it on would run
    /// (remediation plan H11, V12's RP3 arm). A tree that holds it to the
    /// measurement build passes; one where a serving crate enables it, a
    /// dependency table turns it on, it is a default, another feature carries
    /// it under its own name, or a build definition the repository runs asks
    /// for it, is refused.
    #[test]
    fn a_serving_crate_enabling_the_checkpoint_switch_is_refused() {
        assert_eq!(switch_findings("clean", &[]), Vec::<String>::new(), "the tree as it should be");
        let server = "crates/engram-server/Cargo.toml";
        let cypher = "crates/engram-cypher/Cargo.toml";
        let graph = "crates/engram-graph/Cargo.toml";
        let cases: Vec<(&str, Vec<FixtureEdit>, &str)> = vec![
            (
                "server-dependency",
                vec![(
                    server,
                    "engram-graph = { workspace = true }",
                    "engram-graph = { workspace = true, features = [\"no-cancel-checkpoints\"] }",
                )],
                "engram-server",
            ),
            (
                "server-forward",
                vec![(
                    server,
                    "[dependencies]",
                    "[features]\nmeasure = [\"engram-graph/no-cancel-checkpoints\"]\n\n[dependencies]",
                )],
                "engram-server",
            ),
            (
                "server-multi-line",
                vec![(
                    server,
                    "engram-graph = { workspace = true }",
                    "engram-graph = { workspace = true, features = [\n    \"no-cancel-checkpoints\",\n] }",
                )],
                "engram-server",
            ),
            (
                "root",
                vec![(
                    "",
                    "engram-graph = { path = \"crates/engram-graph\" }",
                    "engram-graph = { path = \"crates/engram-graph\", features = [\"no-cancel-checkpoints\"] }",
                )],
                "workspace root",
            ),
            (
                "own-tests",
                vec![(
                    graph,
                    "[dependencies]",
                    "[dev-dependencies]\nengram-graph = { path = \".\", features = [\"no-cancel-checkpoints\"] }\n\n[dependencies]",
                )],
                "[dev-dependencies]",
            ),
            (
                "default",
                vec![(cypher, "no-cancel-checkpoints = []", "default = [\"no-cancel-checkpoints\"]\nno-cancel-checkpoints = []")],
                "default",
            ),
            // An alias in a crate that may name the switch: the default names
            // only the alias, so only the alias's line can be refused.
            (
                "default-alias",
                vec![(
                    cypher,
                    "no-cancel-checkpoints = []",
                    "default = [\"measure\"]\nmeasure = [\"no-cancel-checkpoints\"]\nno-cancel-checkpoints = []",
                )],
                "`measure`",
            ),
            (
                "alias",
                vec![(
                    graph,
                    "[dependencies]",
                    "fast = [\"no-cancel-checkpoints\"]\ndefault = [\"fast\"]\n\n[dependencies]",
                )],
                "`fast`",
            ),
            // The alias a serving crate's dependency table turns on.
            (
                "alias-a-server-enables",
                vec![
                    (graph, "[dependencies]", "measure = [\"no-cancel-checkpoints\"]\n\n[dependencies]"),
                    (server, "engram-graph = { workspace = true }", "engram-graph = { workspace = true, features = [\"measure\"] }"),
                ],
                "`measure`",
            ),
            // The repository's own build definitions: on for every build cargo
            // makes in the tree, or every build the release makes.
            (
                "cargo-config",
                vec![(
                    ".cargo/config.toml",
                    "[alias]",
                    "[build]\nrustflags = [\"--cfg\", \"feature=\\\"no-cancel-checkpoints\\\"\"]\n\n[alias]",
                )],
                ".cargo/config.toml",
            ),
            (
                "workflow",
                vec![(
                    ".github/workflows/release.yml",
                    "-p engram-server",
                    "-p engram-server --features engram-graph/no-cancel-checkpoints",
                )],
                ".github/workflows/release.yml",
            ),
            // Every feature of every member, the switch's among them, with
            // no line naming it.
            (
                "workflow-all-features",
                vec![(
                    ".github/workflows/release.yml",
                    "-p engram-server",
                    "--workspace --all-features",
                )],
                ".github/workflows/release.yml",
            ),
            (
                "build-script",
                vec![(
                    "crates/engram-cypher/build.rs",
                    "",
                    "fn main() {\n    println!(\"cargo:rustc-cfg=feature=\\\"no-cancel-checkpoints\\\"\");\n}\n",
                )],
                "crates/engram-cypher/build.rs",
            ),
        ];
        let missed: Vec<String> = cases
            .into_iter()
            .filter_map(|(name, edits, named)| {
                let found = switch_findings(name, &edits);
                let refused = found.iter().any(|f| f.contains(named) && f.contains("no-cancel-checkpoints"));
                (!refused).then(|| format!("{name}: the rule found {found:?}"))
            })
            .collect();
        assert!(
            missed.is_empty(),
            "the switch was turned on where no measurement build asked for it, and the rule let it through: \
             {missed:#?}"
        );
    }

    /// The rule holds the switch's name to the crates that may name it, so a
    /// name a listed crate no longer declares, or no source gates code on
    /// any more, would be a rule that proves nothing: both are refused.
    #[test]
    fn a_switch_no_crate_declares_or_gates_code_on_is_refused() {
        let found = switch_findings(
            "undeclared",
            &[(
                "crates/engram-bench/Cargo.toml",
                "no-cancel-checkpoints = [\"engram-graph/no-cancel-checkpoints\"]\n",
                "",
            )],
        );
        assert!(
            found.iter().any(|f| f.contains("engram-bench") && f.contains("does not declare")),
            "engram-bench no longer forwards the switch, and the rule found {found:?}"
        );
        let found = switch_findings(
            "ungated",
            &[("crates/engram-cypher/src/cancel.rs", "#[cfg(feature = \"no-cancel-checkpoints\")]\n", "")],
        );
        assert!(
            found.iter().any(|f| f.contains("crates/engram-cypher/src/cancel.rs") && f.contains("gates nothing")),
            "the checkpoints were no longer compiled out behind the switch, and the const that reports the \
             switch held the rule up: {found:?}"
        );

        // A line that only reports the switch is no gate: the const its
        // `cfg!` sets, or the `cfg!` of the boot's list. An attribute and a
        // `cfg!` that branches are.
        let feature = "graph-pad-for-measurement";
        let list = "pub fn measurement_build() -> Vec<MeasurementSwitch> {\n    let mut on = Vec::new();\n    \
                    if cfg!(feature = \"graph-pad-for-measurement\") {\n        \
                    on.push((\"graph-pad-for-measurement\", \"a larger graph\"));\n    }\n    on\n}\n";
        let report = "/// Whether the pad is in.\npub const PADDED: bool = !cfg!(feature = \"graph-pad-for-measurement\");\n";
        let docs = "/// Built with `#[cfg(feature = \"graph-pad-for-measurement\")]`, a larger graph.\npub struct Graph;\n";
        for (what, text, gates) in [
            ("the boot's list", list.to_string(), 0),
            ("a const that reports it", report.to_string(), 0),
            ("a doc comment", docs.to_string(), 0),
            ("an attribute", format!("{list}#[cfg(feature = \"{feature}\")]\nconst PAD: u64 = 0;\n"), 1),
            ("an attribute's cfg_attr", format!("#[cfg_attr(feature = \"{feature}\", inline(always))]\nfn f() {{}}\n"), 1),
            ("a cfg! that branches", format!("{report}fn f() -> u8 {{\n    if cfg!(feature = \"{feature}\") {{ 1 }} else {{ 0 }}\n}}\n"), 1),
        ] {
            assert_eq!(gating_lines(&text, feature), gates, "{what}: {text}");
        }
    }

    /// The manifests cannot hold a build asked for a switch on its command
    /// line: `cargo build -p engram-server --features
    /// engram-graph/no-cancel-checkpoints` builds a server whose statements
    /// nothing can stop. Its boot refuses by name the switches that change a
    /// build by being on, by the list engram-graph's `measurement_build`
    /// keeps, so a switch that list does not name — by its feature's name,
    /// not only in a `cfg!` beside it — and a list that is gone are refused.
    #[test]
    fn a_switch_the_servers_boot_does_not_refuse_is_refused() {
        let graph = "crates/engram-graph/src/lib.rs";
        let push = "        on.push((\"no-cancel-checkpoints\", \"no statement can be stopped\"));\n";
        let cases: Vec<(&str, Vec<FixtureEdit>, &str)> = vec![
            ("unlisted", vec![(graph, push, "")], "does not name it"),
            ("named-only-in-a-cfg", vec![(graph, push, "        let _ = cfg!(feature = \"no-cancel-checkpoints\");\n")], "does not name it"),
            ("no-list", vec![(graph, "pub fn measurement_build(", "pub fn switches_on(")], "no longer defines"),
        ];
        for (name, edits, said) in cases {
            let found = switch_findings(name, &edits);
            assert!(
                found.iter().any(|f| f.contains("no-cancel-checkpoints") && f.contains(said)),
                "{name}: the boot's list does not refuse the checkpoint switch, and the rule found {found:?}"
            );
        }
    }

    /// The three places a measurement build is refused, as the tree holds
    /// them: the boot, the server binary and the library's open.
    const REFUSED_IN_BOOT: &str = "pub(crate) fn boot(make_store: impl FnOnce() -> Store, cfg: ServerConfig) -> Result<Booted> {\n    \
                                   let measurement_weak =\n        \
                                   measurement_build_admitted(&engram_graph::measurement_build(), cfg.measurement_build, None)?;\n    \
                                   let store = make_store();\n    Ok(Booted { store, measurement_weak })\n}\n";
    const REFUSED_IN_MAIN: &str = "fn main() -> std::io::Result<()> {\n    let cfg = ServerConfig::from_env();\n    \
                                   if let Err(e) =\n        \
                                   engram_server::measurement_build_admitted(&engram_graph::measurement_build(), cfg.measurement_build, None)\n    \
                                   {\n        eprintln!(\"[engram-server] {e}\");\n        std::process::exit(2);\n    }\n    \
                                   let lock = DirLock::acquire(&dir, \"pid 1\")?;\n    Ok(())\n}\n";
    const REFUSED_IN_OPEN: &str = "impl Database {\n    pub fn open(options: Options) -> Result<Database, Error> {\n        \
                                   engram_server::measurement_build_admitted(\n            \
                                   &engram_graph::measurement_build(),\n            cfg.measurement_build,\n            \
                                   sec.as_ref(),\n        )\n        .map_err(open_failed)?;\n        \
                                   let lock = DirLock::acquire(d, \"pid 1\")?;\n        Ok(Database { lock })\n    }\n}\n";

    /// What the rule that a measurement build is refused before anything is
    /// opened finds in a tree holding the three places, each with `edits`
    /// made (`(file, from, to)`).
    fn refusal_findings(name: &str, edits: &[FixtureEdit]) -> Vec<String> {
        let root = std::env::temp_dir().join(format!("engram-xtask-refusal-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for (file, text) in [
            ("crates/engram-server/src/lib.rs", REFUSED_IN_BOOT),
            ("crates/engram-server/src/main.rs", REFUSED_IN_MAIN),
            ("crates/engram/src/database.rs", REFUSED_IN_OPEN),
        ] {
            let mut text = text.to_string();
            for &(f, from, to) in edits.iter().filter(|(f, ..)| *f == file) {
                assert!(text.contains(from), "the fixture edit names text {f} holds: {from}");
                text = text.replacen(from, to, 1);
            }
            let p = root.join(file);
            fs::create_dir_all(p.parent().expect("a parent")).expect("dir");
            fs::write(&p, text).expect("fixture file");
        }
        let mut findings = Vec::new();
        measurement_builds_refused(&root, &mut findings);
        let _ = fs::remove_dir_all(&root);
        findings
    }

    /// A measurement build is refused by name in three places, each before
    /// it opens anything: the boot before it opens its store, the server
    /// binary and the library's open before they lock their data directory
    /// (ledger L-1218). The tests drive the boot and the open with a switch
    /// they say the build holds; the binary is driven by none, and a refusal
    /// deleted from any of the three, moved past what it guards, or whose
    /// answer decides nothing, would leave every other check green. Each is
    /// refused by name, and the tree as it stands passes.
    #[test]
    fn a_measurement_build_refusal_removed_or_moved_past_what_it_guards_is_refused() {
        assert_eq!(refusal_findings("clean", &[]), Vec::<String>::new(), "the three places as they should be");
        let (lib, main, open) = (
            "crates/engram-server/src/lib.rs",
            "crates/engram-server/src/main.rs",
            "crates/engram/src/database.rs",
        );
        let cases: Vec<(&str, Vec<FixtureEdit>, &str, &str)> = vec![
            (
                "boot-removed",
                vec![(lib, "measurement_build_admitted(&engram_graph::measurement_build(), cfg.measurement_build, None)?", "None")],
                lib,
                "does not ask",
            ),
            (
                "main-removed",
                vec![(main, "engram_server::measurement_build_admitted(&engram_graph::measurement_build(), cfg.measurement_build, None)", "Ok::<(), String>(())")],
                main,
                "does not ask",
            ),
            (
                "open-removed",
                vec![(open, "engram_server::measurement_build_admitted(\n            &engram_graph::measurement_build(),\n            cfg.measurement_build,\n            sec.as_ref(),\n        )\n        .map_err(open_failed)?;\n", "")],
                open,
                "does not ask",
            ),
            (
                "commented-out",
                vec![(open, "        engram_server::measurement_build_admitted(\n", "        // engram_server::measurement_build_admitted(\n")],
                open,
                "does not ask",
            ),
            (
                "boot-late",
                vec![
                    (lib, "    let store = make_store();\n", ""),
                    (lib, "    let measurement_weak =\n", "    let store = make_store();\n    let measurement_weak =\n"),
                ],
                lib,
                "after",
            ),
            (
                "open-late",
                vec![
                    (open, "        let lock = DirLock::acquire(d, \"pid 1\")?;\n", ""),
                    (open, "        engram_server::measurement_build_admitted(\n", "        let lock = DirLock::acquire(d, \"pid 1\")?;\n        engram_server::measurement_build_admitted(\n"),
                ],
                open,
                "after",
            ),
            ("boot-discarded", vec![(lib, "cfg.measurement_build, None)?;", "cfg.measurement_build, None);")], lib, "decides nothing"),
            ("main-discarded", vec![(main, "std::process::exit(2);", "let _ = e;")], main, "decides nothing"),
            ("open-discarded", vec![(open, ".map_err(open_failed)?;", ".ok();")], open, "decides nothing"),
            ("boot-renamed", vec![(lib, "pub(crate) fn boot(", "pub(crate) fn start(")], lib, "no longer defines"),
            ("open-opens-nothing", vec![(open, "DirLock::acquire(d,", "DirLock::take(d,")], open, "no longer holds"),
        ];
        let missed: Vec<String> = cases
            .into_iter()
            .filter_map(|(name, edits, file, said)| {
                let found = refusal_findings(name, &edits);
                let refused = found.iter().any(|f| f.contains(file) && f.contains(said));
                (!refused).then(|| format!("{name}: the rule found {found:?}"))
            })
            .collect();
        assert!(missed.is_empty(), "a measurement build's refusal was taken away, and the rule let it through: {missed:#?}");

        // The tree as it stands.
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("the repository root");
        let mut found = Vec::new();
        measurement_builds_refused(root, &mut found);
        assert_eq!(found, Vec::<String>::new(), "the tree's boot, binary or open does not refuse a measurement build first");
    }

    /// `engram-bench` is a harness of the measurement switches alone: it may
    /// build with the bookmark switch and name it, and a serving crate that
    /// does either is refused; it may not build with the misroute hook, or
    /// name it, any more than the server may.
    #[test]
    fn the_bench_may_build_with_a_measurement_switch_and_with_no_other_fenced_feature() {
        let write = |path: std::path::PathBuf, text: &str| {
            fs::create_dir_all(path.parent().expect("a parent")).expect("dir");
            fs::write(path, text).expect("fixture file");
        };
        let bench = |root: &Path, krate: &str, feature: &str, item: &str| {
            let dir = root.join("crates").join("engram-bench");
            write(
                dir.join("Cargo.toml"),
                &format!(
                    "[package]\nname = \"engram-bench\"\n\n[dependencies]\n\
                     {krate} = {{ workspace = true, features = [\"{feature}\"] }}\n"
                ),
            );
            write(dir.join("src").join("floor.rs"), &format!("pub fn arm() {{ {item}(true) }}\n"));
        };

        let root = fence_tree("bench-misroute", ROOT_CLEAN, GATED_HOOK);
        bench(&root, "engram-graph", "misroute-for-test", "misroute_for_test");
        let mut found = Vec::new();
        one_fence(&root, misroute_fence(), &mut found);
        let _ = fs::remove_dir_all(&root);
        assert!(
            found.iter().any(|f| f.starts_with("engram-bench enables `misroute-for-test` in [dependencies]")),
            "the bench enabled the misroute hook, and the fence found {found:?}"
        );
        assert!(
            found.iter().any(|f| f.starts_with("crates/engram-bench/src/floor.rs names `misroute_for_test`")),
            "the bench named the misroute hook, and the fence found {found:?}"
        );

        let fence = FENCES
            .iter()
            .find(|f| f.feature == "measurement-switches")
            .expect("the bookmark switch is fenced");
        let switch_tree = |name: &str, server_manifest: &str, server_source: &str| {
            let root = std::env::temp_dir().join(format!("engram-xtask-fence-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            write(root.join("Cargo.toml"), "[workspace]\nmembers = [\"crates/*\"]\n");
            let bolt = root.join("crates").join("engram-bolt");
            write(
                bolt.join("Cargo.toml"),
                "[package]\nname = \"engram-bolt\"\n\n[features]\nmeasurement-switches = []\n",
            );
            write(
                bolt.join("src").join("server.rs"),
                "#[cfg(any(test, feature = \"measurement-switches\"))]\n#[doc(hidden)]\n\
                 pub fn withhold_bookmarks_for_measurement(on: bool) {}\n",
            );
            bench(&root, "engram-bolt", "measurement-switches", "withhold_bookmarks_for_measurement");
            let server = root.join("crates").join("engram-server");
            write(server.join("Cargo.toml"), server_manifest);
            write(server.join("src").join("lib.rs"), server_source);
            let mut found = Vec::new();
            one_fence(&root, fence, &mut found);
            let _ = fs::remove_dir_all(&root);
            found
        };
        let serving = "[package]\nname = \"engram-server\"\n\n[dependencies]\nengram-bolt = { workspace = true }\n";
        assert_eq!(
            switch_tree("bench-switch", serving, "pub fn serve() {}\n"),
            Vec::<String>::new(),
            "the bench builds with the bookmark switch and names it"
        );
        let found = switch_tree(
            "server-switch",
            &serving.replace("workspace = true", "workspace = true, features = [\"measurement-switches\"]"),
            "pub fn serve() { engram_bolt::server::withhold_bookmarks_for_measurement(true) }\n",
        );
        assert!(
            found.iter().any(|f| f.starts_with("engram-server enables `measurement-switches` in [dependencies]")),
            "the server enabled the bookmark switch, and the fence found {found:?}"
        );
        assert!(
            found.iter().any(|f| f.starts_with("crates/engram-server/src/lib.rs names `withhold_bookmarks_for_measurement`")),
            "the server named the bookmark switch, and the fence found {found:?}"
        );
    }

    /// What the rule that a serving crate is built apart from a harness finds
    /// in a tree whose one workflow is `workflow`.
    fn served_build_findings(name: &str, workflow: &str) -> Vec<String> {
        served_build_findings_under(name, workflow, &[])
    }

    /// [`served_build_findings`], with `reviewed` the builds reviewed to
    /// select every member.
    fn served_build_findings_under(name: &str, workflow: &str, reviewed: &[(&str, &str, &str)]) -> Vec<String> {
        let root = std::env::temp_dir().join(format!("engram-xtask-served-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let p = root.join(".github").join("workflows").join("ci.yml");
        fs::create_dir_all(p.parent().expect("a parent")).expect("dir");
        fs::write(&p, workflow).expect("fixture workflow");
        let mut findings = Vec::new();
        served_builds_alone_under(&root, reviewed, &mut findings);
        let _ = fs::remove_dir_all(&root);
        findings
    }

    /// The root manifest is a virtual workspace with no `default-members`,
    /// so a cargo build or run that names no package — `cargo build
    /// --release --bin engram-server`, the natural way to write a server's
    /// build — selects every member, the harnesses among them, and so do
    /// `--workspace`, `--all`, the root's `--manifest-path` and a glob `-p`
    /// that matches them: the server it builds holds the fenced features the
    /// harnesses enable. Each is refused by its line, unless it excludes the
    /// harnesses or is reviewed onto the list; a reviewed entry no workflow
    /// holds is refused too. A build of one member by its manifest, an
    /// install, a cargo subcommand that is no build, and the program's own
    /// arguments after `--` pass.
    #[test]
    fn a_workflow_build_that_names_no_package_selects_every_member_and_is_refused() {
        let step = |command: &str| format!("jobs:\n  build:\n    steps:\n      - run: {command}\n");
        for command in [
            "cargo build --release --workspace --exclude engram-bench --exclude engram-sim",
            "cargo build --workspace --exclude 'engram-s?m' --exclude=engram-bench",
            "cargo build --release --manifest-path crates/engram-server/Cargo.toml",
            "cargo build --release -p engram-server --bin engram-server",
            "cargo run --release -p engram-bench --bin harness -- -p engram-server",
            "cargo +nightly install cargo-fuzz --locked --version 0.13.2",
            "cargo install --path crates/engram-server --locked",
            "cargo +nightly fuzz build",
            "cargo build -p 'engram-s?rver'",
        ] {
            // Beside a build of the server alone, so the rule reads a build
            // whatever the line is.
            let workflow = format!("{}      - run: cargo build --release -p engram-server
", step(command));
            assert_eq!(served_build_findings("apart", &workflow), Vec::<String>::new(), "{command}");
        }
        for command in [
            "cargo build --release --bin engram-server",
            "cargo build --release",
            "cargo b",
            "cargo run --release --bin engram-server -- --data-dir /srv/engram",
            "cargo +1.89 build --workspace",
            "cargo build --all --release",
            "cargo build --workspace --exclude engram-bench",
            "cargo build --release --manifest-path Cargo.toml",
            "cargo build --release -p 'engram-*'",
            "cargo build -p engram-serve? -p \"engram-be*\"",
            "cargo build -p 'engram-[sb]*'",
            "cargo build --workspace --exclude 'engram-[bs]*'",
        ] {
            let found = served_build_findings("every-member", &step(command));
            assert!(
                found.iter().any(|f| f.contains("ci.yml:4 ") && f.contains("engram-server") && f.contains("harness")),
                "`{command}` built the server beside a harness, and the rule found {found:?}"
            );
        }

        // A build reviewed to select every member passes as the workflow
        // writes it, and only so; a reviewed entry nothing holds is refused.
        let msrv = "cargo +${{ steps.msrv.outputs.version }} build --workspace";
        let reviewed = [(".github/workflows/ci.yml", msrv, "proves every member builds on the minimum Rust; serves nothing")];
        assert_eq!(served_build_findings_under("reviewed", &step(msrv), &reviewed), Vec::<String>::new());
        let found = served_build_findings_under("reviewed-moved", &step(&format!("{msrv} --release")), &reviewed);
        assert!(
            found.iter().any(|f| f.contains("ci.yml:4 ") && f.contains("asks for the whole workspace")),
            "a reviewed build that changed passed as reviewed: {found:?}"
        );
        assert!(
            found.iter().any(|f| f.starts_with(".github/workflows/ci.yml holds no") && f.contains(msrv)),
            "a reviewed entry no workflow holds stayed on the list: {found:?}"
        );
    }

    /// One cargo invocation builds each crate once, with every feature any
    /// crate it builds enables on it: the server built beside the bench
    /// holds the bookmark switch the bench builds with, and the CI job that
    /// built them together served that server. A workflow that builds a
    /// serving crate with a harness in one invocation — on one line, over
    /// continued lines, in a folded block, with any toolchain — is refused by
    /// its line; the same builds in invocations of their own, the release's
    /// build, and a comment pass.
    #[test]
    fn a_workflow_that_builds_a_serving_crate_beside_a_harness_is_refused() {
        let clean = "jobs:\n  smoke:\n    steps:\n      - name: Build\n        run: |\n          set -euo pipefail\n          \
                     # once: cargo build -p engram-server -p engram-bench\n          \
                     cargo build --release -p engram-server --bin engram-server\n          \
                     cargo build --release -p engram-bench --bin harness\n          \
                     cargo build -p engram-server && cargo build -p engram-sim\n      \
                     - run: cargo build --release --locked -p engram-server\n      - run: cargo xtask all\n";
        assert_eq!(served_build_findings("clean", clean), Vec::<String>::new(), "the builds apart passed");
        let cases = [
            (
                "one-line",
                "jobs:\n  smoke:\n    steps:\n      - run: |\n          \
                 cargo build --release -p engram-server --bin engram-server -p engram-bench --bin harness\n",
                "ci.yml:5 builds engram-server",
            ),
            (
                "continued",
                "jobs:\n  smoke:\n    steps:\n      - run: |\n          cargo build --release \\\n            \
                 --package engram-server \\\n            --package=engram-sim\n",
                "ci.yml:5 builds engram-server",
            ),
            (
                "folded",
                "jobs:\n  smoke:\n    steps:\n      - name: Build\n        run: >-\n          cargo +1.89 build\n          \
                 -p engram -p engram-bench\n",
                "ci.yml:5 builds engram",
            ),
            (
                "inline-run",
                "jobs:\n  smoke:\n    steps:\n      - run: cargo run -p engram-capi -p engram-sim\n",
                "ci.yml:4 builds engram-capi",
            ),
        ];
        for (name, workflow, line) in cases {
            let found = served_build_findings(name, workflow);
            assert!(
                found.iter().any(|f| f.contains(line) && f.contains("harness")),
                "{name}: a serving crate was built beside a harness, and the rule found {found:?}"
            );
        }
        // The repository's own workflows, as they stand.
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("the repository root");
        let mut found = Vec::new();
        served_builds_alone(root, &mut found);
        assert_eq!(found, Vec::<String>::new(), "the repository's workflows build a serving crate beside a harness");
    }

    /// What the client-input rule finds in a tree holding exactly `files`.
    fn client_input_tree(name: &str, files: &[(&str, &str)]) -> Vec<String> {
        let root = std::env::temp_dir().join(format!("engram-xtask-client-input-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for (file, text) in files {
            let path = root.join(file);
            fs::create_dir_all(path.parent().expect("a parent")).expect("dir");
            fs::write(path, text).expect("fixture source");
        }
        let mut findings = Vec::new();
        client_values_carry_no_identity(&root, &mut findings);
        let _ = fs::remove_dir_all(&root);
        findings
    }

    /// A decoder reading what a caller sends with the client-input decoder.
    const CLIENT_DECODER: &str = "pub(crate) fn decode_one(b: &[u8]) {\n    let _ = Decoder::client_input(b).decode();\n}\n";

    /// What the client-input rule finds in a tree holding Bolt's server side
    /// and the C ABI's parameter decoder, each reading what a caller sends
    /// with the client-input decoder, a file of the embedded facade, and
    /// `extra` beside them (a file of the same name replacing one of them).
    fn client_input_findings(name: &str, extra: &[(&str, &str)]) -> Vec<String> {
        let mut files = vec![
            (BOLT_SERVER, CLIENT_DECODER),
            (CAPI_PARAMS, CLIENT_DECODER),
            ("crates/engram/src/lib.rs", "pub fn open() {}\n"),
        ];
        files.retain(|(f, _)| !extra.iter().any(|(e, _)| e == f));
        files.extend(extra.iter().copied());
        client_input_tree(name, &files)
    }

    /// UTF-8 read as Windows-1252 and written back is refused by its line,
    /// wherever the rule reads (ledger L-1545: control.rs's doc of
    /// `Control::spawn_failure` showed an em dash as three characters), and
    /// nowhere else; the same characters as they are pass.
    #[test]
    fn text_read_as_windows_1252_and_written_back_is_refused() {
        assert_eq!(mis_decoded_lines(&mis_decoded_fixture()), vec![2, 3, 4, 5, 6]);
        let misread = |s: &str| -> String { s.bytes().map(windows_1252).collect() };
        assert_eq!(misread("\u{2014}").chars().count(), 3, "an em dash is three bytes, so three characters misread");
        let root = std::env::temp_dir().join(format!("engram-xtask-mis-decoded-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let write = |rel: &str, text: &str| {
            let path = root.join(rel);
            fs::create_dir_all(path.parent().expect("a parent")).expect("dir");
            fs::write(path, text).expect("text");
        };
        let dash = misread("\u{2014}");
        write("crates/engram-server/src/control.rs", &format!("//! a\n//! b\n/// checks {dash} then\nfn f() {{}}\n"));
        write("crates/engram-capi/include/engram.h", &format!("/* a {} b */\n", misread("\u{2192}")));
        write("docs/book/src/a.md", &format!("# A\n\nsee {} 4\n", misread("\u{a7}")));
        write("README.md", &format!("caf{}\n", misread("\u{e9}")));
        // The openCypher TCK's scenarios and the live tests' JavaScript are
        // text of the tree too.
        write("crates/engram-tck/features/a.feature", &format!("Feature: A\n  Scenario: {dash} b\n"));
        write("crates/engram-server/tests/live/a.mjs", &format!("// a\n// b\n// c {dash} d\n"));
        write("crates/engram-server/src/clean.rs", "/// checks \u{2014} then \u{2192}, caf\u{e9}\n");
        // Not read: a build's output, a measurement's log, a page outside
        // the book's sources, a file that is not UTF-8.
        write("crates/engram-server/target/x.rs", &dash);
        write("measurements/run.md", &dash);
        write("docs/plan.md", &dash);
        fs::write(root.join("crates/engram-server/src/latin1.rs"), b"// caf\xe9 \xe2\x80\n").expect("bytes");
        let (scanned, sites) = mis_decoded_sites(&root);
        let _ = fs::remove_dir_all(&root);
        assert_eq!(
            sites,
            [
                "README.md:1",
                "crates/engram-capi/include/engram.h:1",
                "crates/engram-server/src/control.rs:3",
                "crates/engram-server/tests/live/a.mjs:3",
                "crates/engram-tck/features/a.feature:2",
                "docs/book/src/a.md:3",
            ],
            "read {scanned} file(s)"
        );
        assert_eq!(scanned, 7, "the files read: the six, and the clean one");
    }

    /// A message or a statement written over several source lines keeps each
    /// line's `\`, or the next line's indentation is left in its text: the
    /// realm-offline log line and the counters line read "...did not answer;
    /// <eighteen spaces> its statements..." (ledger L-1417). Such a literal is
    /// reported by its line, a test's as well (ledger L-1600); text laid out
    /// in columns on purpose, a kept continuation, a raw string and a comment
    /// are not.
    #[test]
    fn a_string_that_lost_its_line_continuation_is_refused() {
        let fixture = lost_continuation_fixture();
        assert_eq!(
            lost_continuations(&fixture),
            LOST_CONTINUATION_FIXTURE_LINES.map(|n| (n, 10)).to_vec(),
            "{fixture}"
        );
        let run = " ".repeat(12);
        let root = std::env::temp_dir().join(format!("engram-xtask-continuations-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let write = |rel: &str, text: &str| {
            let path = root.join(rel);
            fs::create_dir_all(path.parent().expect("a parent")).expect("dir");
            fs::write(path, text).expect("source");
        };
        for k in 0..100 {
            write(&format!("crates/c{k}/src/lib.rs"), "pub fn f() {}\n");
        }
        write(
            "crates/engram-server/src/audit.rs",
            &format!("fn refuse() -> String {{\n    format!(\"read by the keystore itself, from{run}a file\")\n}}\n"),
        );
        write("crates/engram-graph/tests/t.rs", "fn q() { run(\"MATCH (n)\\\n         RETURN n\"); }\n");
        let mut findings = Vec::new();
        strings_keep_their_line_continuations(&root, &mut findings);
        let _ = fs::remove_dir_all(&root);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].contains("crates/engram-server/src/audit.rs:2 (12 spaces)"), "{findings:?}");
        assert!(!findings[0].contains("tests/t.rs"), "a test's kept continuation was reported: {findings:?}");
        for (text, width) in [
            ("{x:8.2} ms", true),
            ("{:<22}", true),
            ("{b:>9.0}", true),
            ("{:w$}", true),
            ("{:.1}", false),
            ("{n}", false),
            ("{{k: 8}}", false),
        ] {
            assert_eq!(formats_to_a_width(text), width, "{text}");
        }
    }

    /// A test's message is read by whoever's run it failed, and a test's
    /// statement is the engine's input: a continuation lost from either is the
    /// same garble as one lost from a server's (ledger L-1600). A literal in a
    /// crate's `tests` and one in a `#[cfg(test)]` module are held to the rule.
    #[test]
    fn a_test_files_lost_continuation_is_refused() {
        let run = " ".repeat(12);
        let root = std::env::temp_dir().join(format!("engram-xtask-test-continuations-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let write = |rel: &str, text: &str| {
            let path = root.join(rel);
            fs::create_dir_all(path.parent().expect("a parent")).expect("dir");
            fs::write(path, text).expect("source");
        };
        for k in 0..100 {
            write(&format!("crates/c{k}/src/lib.rs"), "pub fn f() {}\n");
        }
        write("crates/engram-graph/tests/t.rs", &format!("fn q() {{ run(\"MATCH (n){run}RETURN n\"); }}\n"));
        write(
            "crates/engram-server/src/lib.rs",
            &format!("#[cfg(test)]\nmod tests {{\n    fn t() {{ assert!(ok(), \"the store did not answer;{run}the boot refused\"); }}\n}}\n"),
        );
        let mut findings = Vec::new();
        strings_keep_their_line_continuations(&root, &mut findings);
        let _ = fs::remove_dir_all(&root);
        assert!(
            findings.iter().any(|f| f.contains("crates/engram-graph/tests/t.rs:1 (12 spaces)")),
            "a test file's statement that lost its continuation passed: {findings:?}"
        );
        assert!(
            findings.iter().any(|f| f.contains("crates/engram-server/src/lib.rs:3 (12 spaces)")),
            "a test module's message that lost its continuation passed: {findings:?}"
        );
    }

    /// A test that names a fixed directory under the system temporary
    /// directory, in a crate's `tests` or a `#[cfg(test)]` module, is
    /// refused, joined directly or pushed onto a binding, the benchmark
    /// crate's tests and tools included; one whose name carries its process
    /// id is not, and neither is `portbench`'s working directory (ledger
    /// L-1727).
    #[test]
    fn a_temporary_path_every_run_shares_is_refused() {
        let found = shared_temp_paths(TEMP_PATH_FIXTURE);
        assert_eq!(found, TEMP_PATH_FIXTURE_LINES, "{TEMP_PATH_FIXTURE}");
        let root = std::env::temp_dir().join(format!("engram-xtask-temp-paths-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let write = |rel: &str, text: &str| {
            let path = root.join(rel);
            fs::create_dir_all(path.parent().expect("a parent")).expect("dir");
            fs::write(path, text).expect("source");
        };
        for k in 0..300 {
            write(&format!("crates/c{k}/src/lib.rs"), "pub fn f() {}\n");
        }
        write(
            "crates/engram-graph/tests/t.rs",
            "fn t() {\n    let dir = std::env::temp_dir().join(\"engram_edge_probe_into_paged\");\n}\n",
        );
        write(
            "crates/engram-store/src/sst.rs",
            "#[cfg(test)]\nmod tests {\n    fn t() {\n        let dir = std::env::temp_dir();\n        let path = dir.join(\"engram_sst_m0_roundtrip.seg\");\n    }\n}\n",
        );
        write(
            "crates/engram-server/tests/own.rs",
            "fn t() {\n    let dir = std::env::temp_dir().join(format!(\"engram-own-{}\", std::process::id()));\n}\n",
        );
        write(
            "crates/engram-bench/src/bin/portbench.rs",
            "fn main() {\n    let dir = std::env::temp_dir().join(\"engram-paged-seg\");\n}\n",
        );
        write(
            "crates/engram-bench/tests/plan.rs",
            "fn t() {\n    let mut p = std::env::temp_dir();\n    p.push(\"engram-bench-plan.jsonl\");\n}\n",
        );
        write(
            "crates/engram-bench/src/bin/floor.rs",
            "fn main() {\n    let dir = std::env::temp_dir().join(\"engram-boltfloor\");\n}\n",
        );
        let mut findings = Vec::new();
        temp_paths_are_their_processs_own(&root, &mut findings);
        let _ = fs::remove_dir_all(&root);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].contains("crates/engram-graph/tests/t.rs:2"), "{findings:?}");
        assert!(findings[0].contains("crates/engram-store/src/sst.rs:4"), "{findings:?}");
        assert!(
            findings[0].contains("crates/engram-bench/tests/plan.rs:2"),
            "a benchmark crate's test binary, which runs beside the others, was not read: {findings:?}"
        );
        assert!(
            findings[0].contains("crates/engram-bench/src/bin/floor.rs:2"),
            "a benchmark tool other than portbench was not read: {findings:?}"
        );
        assert!(!findings[0].contains("own.rs"), "a path its process owns was refused: {findings:?}");
        assert!(!findings[0].contains("portbench"), "portbench's working directory was read: {findings:?}");
    }

    /// A run of spaces before a placeholder is a lost continuation when a
    /// sentence comes before it: `"...through the live          OpenBao:
    /// {unwrapped:?}"` would have passed while any run before a `{` did
    /// (ledger L-1600). A label aligned to its value lays a column out: a
    /// short one at the literal's start, ending in `:`.
    #[test]
    fn a_run_before_a_placeholder_that_follows_a_sentence_is_refused() {
        let run = " ".repeat(10);
        for text in [
            format!("a key-table backup from before the drop unwrapped the column key through the live OpenBao:{run}{{unwrapped:?}}"),
            format!("the realm did not answer;{run}{{n}} statements refused"),
            format!("MATCH (n:N){run}RETURN n"),
        ] {
            assert_eq!(lost_continuation(&text), Some(10), "{text}");
        }
        for text in [
            format!("compared:{run}{{compared}}"),
            format!("hnsw alone:{run}p50 {{a50:.3}} ms"),
        ] {
            assert_eq!(lost_continuation(&text), None, "{text}");
        }
    }

    /// A continuation lost after a literal's first word is refused like one
    /// lost after a sentence: `"MATCH" + run + "(n) RETURN n"` is a statement
    /// the engine is sent with a continuation line's indentation in it, and a
    /// single word before the run passed as a label aligned to its value
    /// (ledger L-1724). A column after a word is written as a width
    /// (`{:<9}1.000`); a label ending in `:` still aligns its value.
    #[test]
    fn a_run_after_a_literals_first_word_is_a_lost_continuation() {
        let run = " ".repeat(10);
        for text in [format!("MATCH{run}(n) RETURN n"), format!("RETURN{run}n"), format!("A{run}1.000")] {
            assert_eq!(lost_continuation(&text), Some(10), "{text}");
        }
        for text in [format!("compared:{run}{{compared}}"), format!("{{:<9}}{run}1.000"), "A {ma:>12.3}".to_string()] {
            assert_eq!(lost_continuation(&text), None, "{text}");
        }
    }

    /// A library crate can give Bolt's codec a name in one file and use it in
    /// another: `pub use engram_bolt::packstream as wire;` at its root, then
    /// `crate::wire::decode_value(p)` elsewhere; `extern crate engram_bolt as
    /// b;`; or the mapping or the decoder renamed at the root and imported or
    /// named through `crate::` in another file (ledger L-766). Each is
    /// reported where it is used. A name of one crate is not another crate's:
    /// the C ABI's own `crate::wire` is not the facade's alias.
    #[test]
    fn a_bolt_alias_made_in_another_file_of_the_crate_is_resolved() {
        let planted = client_input_findings(
            "across-files",
            &[
                (
                    "crates/engram/src/lib.rs",
                    "pub use engram_bolt::packstream as wire;\n\
                     pub(crate) use engram_bolt::packstream::{decode_value as full, Decoder as Reader};\n\
                     extern crate engram_bolt as bolt_crate;\npub fn open() {}\n",
                ),
                ("crates/engram/src/session.rs", "fn run(p: Pack) {\n    let _ = crate::wire::decode_value(p);\n}\n"),
                (
                    "crates/engram/src/values.rs",
                    "use crate::full;\nfn run(p: Pack, b: &[u8]) {\n    let _ = full(p);\n    let _ = crate::full(p);\n    \
                     let _ = crate::Reader::new(b);\n}\n",
                ),
                (
                    "crates/engram/src/params.rs",
                    "use super::wire as w;\nfn run(p: Pack) {\n    let _ = w::decode_value(p);\n    \
                     let _ = crate::bolt_crate::packstream::decode_value(p);\n}\n",
                ),
                (
                    "crates/engram-capi/src/safe/values.rs",
                    "extern crate engram_bolt as b;\nfn run(p: Pack) {\n    let _ = b::decode_value(p);\n}\n",
                ),
                (
                    "crates/engram-capi/src/safe/own.rs",
                    "fn find(b: &[u8]) {\n    let _ = crate::wire::decode_value(\"the value\", b);\n}\n",
                ),
            ],
        );
        for site in [
            "crates/engram/src/lib.rs:2",
            "crates/engram/src/session.rs:2",
            "crates/engram/src/values.rs:1",
            "crates/engram/src/values.rs:3",
            "crates/engram/src/values.rs:4",
            "crates/engram/src/values.rs:5",
            "crates/engram/src/params.rs:3",
            "crates/engram/src/params.rs:4",
            "crates/engram-capi/src/safe/values.rs:3",
        ] {
            assert!(
                planted.iter().any(|f| f.contains(&format!("\"{site}\""))),
                "Bolt's full graph mapping, named in another file of its crate, went unreported at {site}: {planted:?}"
            );
        }
        assert!(
            !planted.iter().any(|f| f.contains("safe/own.rs")),
            "the C ABI's own module was taken for the facade's alias of Bolt's: {planted:?}"
        );
    }

    /// A glob binds names too: Bolt's codec globbed at a crate's root makes
    /// `crate::decode_value` Bolt's in every other file, and a file that globs
    /// `crate::*` or `super::*` takes every name the crate's other files gave
    /// Bolt's crate, codec, mapping and decoder (ledger L-766). Neither a
    /// block comment nor a string literal over several lines is code: `fn
    /// decode_value` or a `use` of a crate's own in either hides no call.
    #[test]
    fn a_glob_a_block_comment_or_a_string_hides_no_bolt_decode() {
        let planted = client_input_findings(
            "globs-and-comments",
            &[
                ("crates/engram/src/lib.rs", "pub use engram_bolt::packstream::*;\npub fn open() {}\n"),
                (
                    "crates/engram/src/session.rs",
                    "fn run(p: Pack) {\n    let _ = crate::decode_value(p);\n    let _ = super::decode_value(p);\n}\n",
                ),
                (
                    "crates/engram/src/commented.rs",
                    "use engram_bolt::packstream::*;\n/* fn decode_value */\nfn run(p: Pack) {\n    \
                     let _ = decode_value(p);\n}\n",
                ),
                (
                    "crates/engram/src/noted.rs",
                    "const NOTE: &str = \"a note,\nfn decode_value is the server's\";\nfn run(p: Pack) {\n    \
                     let _ = decode_value(p);\n}\n",
                ),
                (
                    "crates/engram/src/hushed.rs",
                    "/* use crate::own::decode_value; */\nfn run(p: Pack) {\n    let _ = decode_value(p);\n}\n",
                ),
                (
                    "crates/engram/src/own_call.rs",
                    "fn find(b: &[u8]) {\n    let _ = crate::own::decode_value(\"the value\", b);\n}\n",
                ),
                (
                    "crates/engram-capi/src/lib.rs",
                    "pub use engram_bolt::packstream as wire;\n\
                     pub(crate) use engram_bolt::packstream::{decode_value as full, Decoder as Reader};\n",
                ),
                (
                    "crates/engram-capi/src/safe/values.rs",
                    "use crate::*;\nfn run(p: Pack, b: &[u8]) {\n    let _ = wire::decode_value(p);\n    \
                     let _ = Reader::new(b);\n    let _ = full(p);\n}\n",
                ),
                ("crates/engram-capi/src/params.rs", "use super::*;\nfn run(p: Pack) {\n    let _ = wire::decode_value(p);\n}\n"),
                (
                    "crates/engram-capi/src/safe/own.rs",
                    "use crate::*;\nfn find(b: &[u8]) {\n    let _ = eve::decode_value(\"the value\", b);\n}\n",
                ),
            ],
        );
        for site in [
            "crates/engram/src/session.rs:2",
            "crates/engram/src/session.rs:3",
            "crates/engram/src/commented.rs:4",
            "crates/engram/src/noted.rs:4",
            "crates/engram/src/hushed.rs:3",
            "crates/engram-capi/src/safe/values.rs:3",
            "crates/engram-capi/src/safe/values.rs:4",
            "crates/engram-capi/src/safe/values.rs:5",
            "crates/engram-capi/src/params.rs:3",
        ] {
            assert!(
                planted.iter().any(|f| f.contains(&format!("\"{site}\""))),
                "Bolt's full graph mapping, behind a glob, a comment or a string, went unreported at {site}: \
                 {planted:?}"
            );
        }
        for clean in [
            "crates/engram/src/lib.rs",
            "crates/engram/src/own_call.rs",
            "crates/engram-capi/src/safe/own.rs",
            "crates/engram/src/noted.rs:2",
        ] {
            assert!(
                !planted.iter().any(|f| f.contains(&format!("\"{clean}"))),
                "a glob's own line, another path's decode_value or a string's text was reported ({clean}): \
                 {planted:?}"
            );
        }
    }

    /// The fixture builds run the cargo that runs the gate, from a directory
    /// under a target directory ([`fixture_dirs`]). Run directly rather than through `cargo
    /// xtask`, nothing in the environment names a toolchain, and that cargo
    /// calls rustup's `rustc` proxy from each registry crate's directory, where
    /// it resolves the machine's default toolchain: a hygiene run left `stable`
    /// without its cargo (ledger L-1419). Each fixture build is given the
    /// toolchain of the cargo that runs it.
    #[test]
    fn a_fixture_build_uses_the_toolchain_of_the_cargo_that_runs_it() {
        let home = std::env::temp_dir().join(format!("engram-xtask-fixture-toolchain-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let toolchain = "1.95.0-x86_64-unknown-linux-gnu";
        let bin = home.join("toolchains").join(toolchain).join("bin");
        fs::create_dir_all(&bin).expect("dir");
        let exe = std::env::consts::EXE_SUFFIX;
        let (cargo, rustc) = (bin.join(format!("cargo{exe}")), bin.join(format!("rustc{exe}")));
        fs::write(&cargo, "").expect("cargo");
        fs::write(&rustc, "").expect("rustc");
        let cmd = fixture_build(&home, &home.join("build"), &cargo, &|_| None).expect("a fixture build");
        let given = |key: &str| {
            cmd.get_envs()
                .find(|(k, _)| *k == key)
                .and_then(|(_, v)| v.map(std::ffi::OsStr::to_os_string))
        };
        assert_eq!(
            given("RUSTUP_TOOLCHAIN"),
            Some(toolchain.into()),
            "a fixture build was given no toolchain, so the crates it builds outside the tree compile \
             with the machine's default"
        );
        assert_eq!(given("RUSTC"), Some(rustc.into_os_string()));
        let _ = fs::remove_dir_all(&home);
    }

    /// The paths beneath `dir`, each relative to it, directories included.
    fn listing(dir: &Path) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let mut todo = vec![dir.to_path_buf()];
        while let Some(d) = todo.pop() {
            for e in fs::read_dir(&d).into_iter().flatten().flatten() {
                let p = e.path();
                out.insert(rel(dir, &p));
                if p.is_dir() {
                    todo.push(p);
                }
            }
        }
        out
    }

    /// A gate run told where to build writes nothing into the tree it judges
    /// (ledger L-1472). Gating a frozen snapshot with `CARGO_TARGET_DIR`
    /// outside it, `cargo xtask all` still left 854 MB of fixture build at
    /// `<snapshot>/target/hygiene-gate-build`, so the run changed the tree a
    /// peer had fingerprinted. The fixture crate and its build go under the
    /// target directory cargo was given, and under the tree's own `target`
    /// only when none was. The build is what wrote the 854 MB, so the cargo
    /// here is a stand-in that writes a mark into the target directory each
    /// fixture build is given, and the mark must land outside the tree.
    #[test]
    fn the_fixture_pairs_write_nothing_into_the_tree_when_told_where_to_build() {
        let base = std::env::temp_dir().join(format!("engram-xtask-fixture-home-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let (tree, target) = (base.join("tree"), base.join("elsewhere"));
        fs::create_dir_all(tree.join("crates")).expect("a tree");
        fs::write(tree.join("Cargo.toml"), "[workspace]\n").expect("a manifest");
        let before = listing(&tree);
        let cargo = marking_cargo(&base.join("stub"));
        let told = |k: &str| match k {
            "CARGO_TARGET_DIR" => Some(target.clone().into_os_string()),
            "RUSTUP_TOOLCHAIN" => Some("1.95.0".into()),
            _ => None,
        };
        let mut findings = Vec::new();
        run_pairs(&tree, &cargo, &told, &mut findings);
        let gained: Vec<String> = listing(&tree).difference(&before).cloned().collect();
        assert!(gained.is_empty(), "the gate wrote into the tree it gates, told to build elsewhere: {gained:?}");
        let marks = |dir: &Path| listing(dir).into_iter().filter(|p| p.ends_with(MARK)).collect::<Vec<_>>();
        assert_eq!(
            marks(&target),
            vec![format!("hygiene-gate-build/{MARK}")],
            "the fixture builds were not given a build directory under the target directory named: {findings:?}"
        );

        // Told nothing, the tree's own `target` is where they go.
        let untold = |k: &str| (k == "RUSTUP_TOOLCHAIN").then(|| "1.95.0".into());
        run_pairs(&tree, &cargo, &untold, &mut Vec::new());
        assert_eq!(
            marks(&tree),
            vec![format!("target/hygiene-gate-build/{MARK}")],
            "with no target directory named, the fixture builds left the tree's target"
        );
        let _ = fs::remove_dir_all(&base);
    }

    /// The file [`marking_cargo`] leaves in the target directory it is given.
    const MARK: &str = "built-here";

    /// A cargo, in `dir`, that builds nothing: it writes [`MARK`] into the
    /// `CARGO_TARGET_DIR` it is run with, as a build writes its output there,
    /// and fails, so a test sees where a fixture build would have written.
    fn marking_cargo(dir: &Path) -> PathBuf {
        fs::create_dir_all(dir).expect("a directory for the stand-in cargo");
        #[cfg(windows)]
        let cargo = {
            let cargo = dir.join("cargo.cmd");
            let script = format!(
                "@echo off\r\nif not exist \"%CARGO_TARGET_DIR%\" mkdir \"%CARGO_TARGET_DIR%\"\r\n\
                 echo built> \"%CARGO_TARGET_DIR%\\{MARK}\"\r\nexit /b 1\r\n"
            );
            fs::write(&cargo, script).expect("the stand-in cargo");
            cargo
        };
        #[cfg(unix)]
        let cargo = {
            use std::os::unix::fs::PermissionsExt;
            let cargo = dir.join("cargo");
            let script = format!(
                "#!/bin/sh\nmkdir -p \"$CARGO_TARGET_DIR\" && echo built > \"$CARGO_TARGET_DIR/{MARK}\"\nexit 1\n"
            );
            fs::write(&cargo, script).expect("the stand-in cargo");
            fs::set_permissions(&cargo, fs::Permissions::from_mode(0o755)).expect("an executable stand-in");
            cargo
        };
        cargo
    }

    /// Gate G1 holds for the library as for the server: what a C caller
    /// passes as parameters, or a program hands the embedded facade, is
    /// client input as a Bolt message is. A `Decoder::new` planted in a file
    /// shaped like the C ABI's, or Bolt's `decode_value` in the facade's —
    /// from Bolt's crate root, or renamed in the C ABI's own decoder — is
    /// reported by name; the same tree without them passes; the C ABI's own
    /// `decode_value`, which decodes as a server does, is not Bolt's, called
    /// where it is defined or imported by name; and a tree in which either
    /// crate holds nothing the rule scans fails, since the rule would be
    /// checking nothing of it.
    #[test]
    fn the_client_input_rule_reaches_the_c_abi() {
        assert_eq!(client_input_findings("clean", &[]), Vec::<String>::new(), "the tree as it is passes");
        let own = "pub(crate) fn decode_value(what: &str, b: &[u8]) {\n    decode_one(b);\n}\n\
                   fn find(b: &[u8]) {\n    let _ = eve::decode_value(\"the value\", b);\n}\n";
        let imported = "use crate::safe::eve::{decode_map, decode_value};\n\
                        fn find(b: &[u8]) {\n    let _ = decode_value(\"the value\", b);\n}\n";
        assert_eq!(
            client_input_findings(
                "own",
                &[("crates/engram-capi/src/safe/values.rs", own), ("crates/engram-capi/src/safe/session.rs", imported)]
            ),
            Vec::<String>::new(),
            "the C ABI's own decode_value was taken for Bolt's"
        );
        let renamed = "use engram_bolt::packstream::{self, Decoder, decode_value as full};\n\
                       pub(crate) fn decode_value(what: &str, b: &[u8]) {\n    let _ = Decoder::client_input(b).decode();\n}\n\
                       fn param(p: Pack) {\n    let _ = full(p);\n}\n";
        let planted = client_input_findings(
            "planted",
            &[
                (
                    "crates/engram-capi/src/safe/params.rs",
                    "pub(crate) fn params(b: &[u8]) {\n    let _ = Decoder::new(b).decode();\n}\n",
                ),
                (
                    "crates/engram/src/session.rs",
                    "use engram_bolt::packstream;\nfn run(p: Pack) {\n    let _ = packstream::decode_value(p);\n}\n",
                ),
                ("crates/engram/src/values.rs", "fn run(p: Pack) {\n    let _ = engram_bolt::decode_value(p);\n}\n"),
                (CAPI_PARAMS, renamed),
            ],
        );
        for site in [
            "crates/engram-capi/src/safe/params.rs:2",
            "crates/engram/src/session.rs:3",
            "crates/engram/src/values.rs:2",
            "crates/engram-capi/src/safe/eve.rs:1",
            "crates/engram-capi/src/safe/eve.rs:6",
        ] {
            assert!(
                planted.iter().any(|f| f.contains(&format!("\"{site}\""))),
                "the full graph mapping planted at {site} was not reported: {planted:?}"
            );
        }
        // The facade gone, or holding only the file the rule exempts.
        let decoders = [(BOLT_SERVER, CLIENT_DECODER), (CAPI_PARAMS, CLIENT_DECODER)];
        for facade in [&[][..], &[("crates/engram/src/wire.rs", "")][..]] {
            let found = client_input_tree("no-facade", &[&decoders[..], facade].concat());
            assert!(
                found.iter().any(|f| f.starts_with("crates/engram/src") && f.contains("checking nothing")),
                "a tree whose facade holds {facade:?} passed: {found:?}"
            );
        }
    }
}
