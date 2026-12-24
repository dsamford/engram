//! A seek asks a declared key for no more ids than it can use, and the index
//! stops counting there (ledger L-2300).
//!
//! An application keys most of its point reads and writes by a unique id
//! beside the owner's:
//!
//! ```text
//! UNWIND $updates AS u
//! MATCH (n:Alder {nodeId: u.nodeId, userId: $userId})
//! SET n.chestnutKnot = u.score, n.priority = u.priority, ..
//! ```
//!
//! On a loaded server (2026-11-12) a read by `{nodeId: $id, userId: $uid}` took 3.6
//! to 3.8 ms where `{nodeId: $id}` alone took 0.06 ms, and the write above,
//! a thousand rows a statement, 5.2 to 20.0 s a run. `nodeId` names one
//! node; the owner holds 39,129 of the label's 39,166. A bounded probe
//! counts its range before it gathers, and under an overlay the count walked
//! the range: every entry the owner holds, to decline a key bounded at one
//! id. A second declared key was gathered for the intersection whenever it
//! held up to 16,384 ids, and the keys were probed in the order written.
//!
//! Held here: such a seek gathers one key, in either order of its keys and
//! in both lanes, and with an overlay on the owner's index walks a bounded
//! number of its entries; the owner is still tested on the candidate; a
//! second key worth its gather is intersected as before, at the bound and
//! not past it; a narrower key behind a wider text answer still wins; and the
//! application's write finds each row by one gather. Every answer is the label
//! scan's.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const INTERSECTED: &str = "interp.seed intersected a second declared key";
const LEFT_ALONE: &str =
    "interp.seed left a second declared key alone: it holds more ids than the winner's candidates are worth";
const FIRST_LOOK: &str = "interp.seed took the declared key that answered its first look";
const GATHERS: &str = "index.range queries";
const COUNT_WALKED: &str = "index.entries walked to count a range under an overlay";

fn counted(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_stmt(g, &stmt, params));
    (r.unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows, c.into_iter().collect())
}

/// The statement over the label scan (no seek at all).
fn scanned(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    g.set_property_seek(false);
    let rows = counted(g, src, params).0;
    g.set_property_seek(true);
    rows
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}

/// Six thousand mails, three thousand an owner, each with its own `nodeId`;
/// one in thirty is `flagged` (two hundred), mails 0 to 127 carry `batch:
/// 'b'`, mails 0 to 299 `band: 'x'`, mails 0 to 199 a `note` that holds
/// "abcdef", and mails pair up in threads of two. `nodeId`, `userId` (and
/// the composite it leads, as production declares it), `flag`, `batch`,
/// `band` and `thread` are declared, and a trigram index on `note`.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for q in [
        "CREATE INDEX mail_node FOR (n:Mail) ON (n.nodeId)",
        "CREATE INDEX mail_user_type FOR (n:Mail) ON (n.userId, n.nodeType)",
        "CREATE INDEX mail_user FOR (n:Mail) ON (n.userId)",
        "CREATE INDEX mail_flag FOR (n:Mail) ON (n.flag)",
        "CREATE INDEX mail_batch FOR (n:Mail) ON (n.batch)",
        "CREATE INDEX mail_thread FOR (n:Mail) ON (n.thread)",
        "CREATE INDEX mail_band FOR (n:Mail) ON (n.band)",
        "CREATE TRIGRAM INDEX mail_note FOR (n:Mail) ON (n.note)",
    ] {
        counted(&g, q, BTreeMap::new());
    }
    for i in 0..6_000i64 {
        let mut props: BTreeMap<String, Value> = [
            ("nodeId", Value::Str(format!("n-{i:05}"))),
            ("userId", Value::Str(format!("u-{}", i % 2))),
            ("nodeType", s("email")),
            ("subject", Value::Str(format!("subject {i}"))),
            ("score", Value::Float(0.3)),
            ("flag", s(if i % 30 == 0 { "flagged" } else { "plain" })),
            ("thread", Value::Str(format!("t-{}", i / 2))),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        if i < 128 {
            props.insert("batch".to_string(), s("b"));
        }
        if i < 200 {
            props.insert("note".to_string(), Value::Str(format!("abcdef {i}")));
        }
        if i < 300 {
            props.insert("band".to_string(), s("x"));
        }
        g.create_node(&["Mail".to_string()], &props).expect("a mail");
    }
    g
}

fn keys(id: &str, user: &str) -> BTreeMap<String, Value> {
    BTreeMap::from([("id".to_string(), s(id)), ("uid".to_string(), s(user))])
}

/// The point read, in either order of its keys and with the owner in the
/// WHERE.
const POINT_READS: [&str; 3] = [
    "MATCH (n:Mail {nodeId: $id, userId: $uid}) RETURN n.subject AS subject",
    "MATCH (n:Mail {userId: $uid, nodeId: $id}) RETURN n.subject AS subject",
    "MATCH (n:Mail {nodeId: $id}) WHERE n.userId = $uid RETURN n.subject AS subject",
];

/// THE POINT READ GATHERS ONE KEY, in both lanes and whichever key is written
/// first: the `nodeId`'s one id. The owner's three thousand are counted as
/// far as the bound and left.
#[test]
fn a_point_read_by_its_id_and_its_owner_gathers_one_key() {
    for columnar in [true, false] {
        let g = estate();
        g.set_columnar_scans(columnar);
        for q in POINT_READS {
            let want = scanned(&g, q, keys("n-00042", "u-0"));
            assert_eq!(want, [vec![s("subject 42")]], "columnar {columnar}: `{q}`");
            // The indexes are built on their first probe; hold the second run.
            let _ = counted(&g, q, keys("n-00042", "u-0"));
            let (rows, c) = counted(&g, q, keys("n-00042", "u-0"));
            assert_eq!(rows, want, "columnar {columnar}: `{q}`");
            assert_eq!(count(&c, GATHERS), 1, "columnar {columnar}: `{q}`: {c:#?}");
            assert_eq!(count(&c, INTERSECTED), 0, "columnar {columnar}: `{q}`: {c:#?}");
        }
    }
}

/// UNDER AN OVERLAY THE COUNT STOPS AT THE BOUND. One mail of the owner's is
/// written, so the owner's index has an entry pending and a count of its
/// range is a walk. The premise: a seek by the owner alone walks as far as
/// its own bound (2,049 entries and a first look's 65). The point read
/// walks a few dozen entries, not the owner's three thousand.
#[test]
fn under_an_overlay_the_owners_entries_are_counted_no_further_than_the_bound() {
    for columnar in [true, false] {
        let g = estate();
        g.set_columnar_scans(columnar);
        for q in POINT_READS {
            let _ = counted(&g, q, keys("n-00042", "u-0"));
        }
        counted(&g, "CREATE (:Mail {nodeId: 'n-new', userId: 'u-0', nodeType: 'email', thread: 't-new', flag: 'plain'})", BTreeMap::new());
        let wide = "MATCH (n:Mail {userId: $uid}) RETURN count(n) AS n";
        let (rows, c) = counted(&g, wide, keys("x", "u-0"));
        assert_eq!(rows, [vec![Value::Int(3_001)]], "columnar {columnar}");
        let premise = count(&c, COUNT_WALKED);
        for q in POINT_READS {
            let (rows, c) = counted(&g, q, keys("n-00042", "u-0"));
            assert_eq!(rows, [vec![s("subject 42")]], "columnar {columnar}: `{q}`");
            assert!(
                count(&c, COUNT_WALKED) <= 200,
                "columnar {columnar}: `{q}`: {} entries walked to count (the owner alone: {premise}): {c:#?}",
                count(&c, COUNT_WALKED)
            );
            assert_eq!(count(&c, GATHERS), 1, "columnar {columnar}: `{q}`: {c:#?}");
        }
        // The premise, on the general path (the columnar lane counts the
        // owner alone by another road): the owner's index has an overlay,
        // and a count of its range walks as far as the seek's own bound.
        if !columnar {
            assert!(premise >= 1_000, "the premise: a seek by the owner alone walked {premise} entries to count");
        }
    }
}

/// A CANDIDATE THE OWNER'S KEY WOULD HAVE DROPPED IS DROPPED BY THE MAP: mail
/// 42 is `u-0`'s; asked for as `u-1`'s, and as nobody's, it answers nothing,
/// as the scan does.
#[test]
fn the_owner_is_still_tested_on_the_candidate() {
    for columnar in [true, false] {
        let g = estate();
        g.set_columnar_scans(columnar);
        for user in ["u-1", "u-none"] {
            for q in POINT_READS {
                assert_eq!(scanned(&g, q, keys("n-00042", user)), Vec::<Vec<Value>>::new());
                let _ = counted(&g, q, keys("n-00042", user));
                let (rows, _) = counted(&g, q, keys("n-00042", user));
                assert!(rows.is_empty(), "columnar {columnar}, {user}: `{q}`: {rows:?}");
            }
        }
    }
}

/// A SECOND KEY WORTH ITS GATHER IS INTERSECTED, AS BEFORE (the general
/// path's seek; fix 66). A thread holds two mails: the winner is two ids,
/// worth 128 of another key's. `batch: 'b'` holds exactly 128 and is
/// intersected; `flag: 'flagged'` holds 200 and is left alone. Both answer
/// what the scan answers.
#[test]
fn a_second_key_is_intersected_up_to_what_the_winner_is_worth() {
    let g = estate();
    g.set_columnar_scans(false);
    let none = BTreeMap::new;
    let at_the_bound = "MATCH (n:Mail {thread: 't-0', batch: 'b'}) RETURN n.nodeId AS id ORDER BY id";
    let want = scanned(&g, at_the_bound, none());
    assert_eq!(want.len(), 2);
    let _ = counted(&g, at_the_bound, none());
    let (rows, c) = counted(&g, at_the_bound, none());
    assert_eq!(rows, want);
    assert_eq!(count(&c, INTERSECTED), 1, "128 ids for two candidates are gathered: {c:#?}");
    assert_eq!(count(&c, LEFT_ALONE), 0, "{c:#?}");
    assert_eq!(count(&c, FIRST_LOOK), 1, "{c:#?}");

    let past_it = "MATCH (n:Mail {thread: 't-0', flag: 'flagged'}) RETURN n.nodeId AS id ORDER BY id";
    let want = scanned(&g, past_it, none());
    assert_eq!(want, [vec![s("n-00000")]]);
    let _ = counted(&g, past_it, none());
    let (rows, c) = counted(&g, past_it, none());
    assert_eq!(rows, want);
    assert_eq!(count(&c, INTERSECTED), 0, "200 ids for two candidates are not: {c:#?}");
    assert_eq!(count(&c, LEFT_ALONE), 1, "{c:#?}");
}

/// A KEY NO FIRST LOOK ANSWERS IS PROBED AS IT WAS: two keys that each hold
/// more than a first look asks for. `batch: 'b'` (128) beside `userId:
/// 'u-0'` (3,000): the batch is gathered and the owner's key bounded by it;
/// the answer is the scan's 64.
#[test]
fn keys_past_the_first_look_are_probed_as_they_were() {
    for columnar in [true, false] {
        let g = estate();
        g.set_columnar_scans(columnar);
        for q in [
            "MATCH (n:Mail {batch: 'b', userId: 'u-0'}) RETURN count(n) AS n",
            "MATCH (n:Mail {userId: 'u-0', batch: 'b'}) RETURN count(n) AS n",
        ] {
            let want = scanned(&g, q, BTreeMap::new());
            assert_eq!(want, [vec![Value::Int(64)]]);
            let _ = counted(&g, q, BTreeMap::new());
            let (rows, c) = counted(&g, q, BTreeMap::new());
            assert_eq!(rows, want, "columnar {columnar}: `{q}`");
            assert_eq!(count(&c, FIRST_LOOK), 0, "columnar {columnar}: `{q}`: {c:#?}");
        }
    }
}

/// A NARROWER KEY BEHIND A WIDER ANSWER STILL WINS (the columnar lane, where
/// a text seek may hold the best before the equalities are looked at). The
/// trigram index answers `note CONTAINS 'abcdef'` with 200 mails. `batch:
/// 'b'` holds 128: past a first look's 64 and under the 200, so it is
/// gathered in the second round and is the anchor. `band: 'x'` holds 300:
/// it is asked for no more than the 200 and the trigram's answer stands.
/// The anchor's kind says which (`a_starts_anchor_is_counted_by_its_kind`).
#[test]
fn a_narrower_key_behind_a_wider_answer_still_wins() {
    const BY_A_DECLARED_KEY: [&str; 2] =
        ["interp.seed answered by a declared index", "interp.seed answered by the most selective declared index"];
    const BY_THE_TRIGRAMS: &str = "interp.seed answered by a trigram index";
    let g = estate();
    let narrower = "MATCH (n:Mail) WHERE n.note CONTAINS 'abcdef' AND n.batch = 'b' RETURN n.nodeId AS id ORDER BY id";
    let want = scanned(&g, narrower, BTreeMap::new());
    assert_eq!(want.len(), 128);
    let _ = counted(&g, narrower, BTreeMap::new());
    let (rows, c) = counted(&g, narrower, BTreeMap::new());
    assert_eq!(rows, want);
    assert_eq!(count(&c, BY_A_DECLARED_KEY[0]) + count(&c, BY_A_DECLARED_KEY[1]), 1, "{c:#?}");
    assert_eq!(count(&c, BY_THE_TRIGRAMS), 0, "{c:#?}");

    let wider = "MATCH (n:Mail) WHERE n.note CONTAINS 'abcdef' AND n.band = 'x' RETURN n.nodeId AS id ORDER BY id";
    let want = scanned(&g, wider, BTreeMap::new());
    assert_eq!(want.len(), 200);
    let _ = counted(&g, wider, BTreeMap::new());
    let (rows, c) = counted(&g, wider, BTreeMap::new());
    assert_eq!(rows, want);
    assert_eq!(count(&c, BY_THE_TRIGRAMS), 1, "{c:#?}");
    assert_eq!(count(&c, BY_A_DECLARED_KEY[0]) + count(&c, BY_A_DECLARED_KEY[1]), 0, "{c:#?}");
}

/// THE APPLICATION'S WRITE: five hundred rows, each found by its `nodeId` and
/// written; the owner's key is left alone for each.
#[test]
fn the_reprioritization_write_finds_each_row_by_its_id() {
    let g = estate();
    let updates: Vec<Value> = (0..500i64)
        .map(|k| {
            Value::Map(
                [
                    ("nodeId".to_string(), Value::Str(format!("n-{:05}", k * 2))),
                    ("score".to_string(), Value::Float(0.9)),
                ]
                .into_iter()
                .collect::<BTreeMap<String, Value>>(),
            )
        })
        .collect();
    let params = BTreeMap::from([("updates".to_string(), Value::List(updates.into())), ("userId".to_string(), s("u-0"))]);
    let write = "UNWIND $updates AS u MATCH (n:Mail {nodeId: u.nodeId, userId: $userId}) SET n.score = u.score, \
                 n.subject = 'rescored' RETURN count(n) AS n";
    let (rows, c) = counted(&g, write, params);
    assert_eq!(rows, [vec![Value::Int(500)]]);
    assert_eq!(count(&c, INTERSECTED), 0, "{c:#?}");
    assert_eq!(count(&c, LEFT_ALONE), 500, "{c:#?}");
    assert_eq!(count(&c, FIRST_LOOK), 500, "{c:#?}");
    let (rows, _) = counted(&g, "MATCH (n:Mail) WHERE n.score > 0.5 RETURN count(n) AS n", BTreeMap::new());
    assert_eq!(rows, [vec![Value::Int(500)]]);
}
