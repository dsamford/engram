//! A page's wide values are read for the page's rows alone (ledger L-2333).
//!
//! A loaded server on build 1058 refused new statements at its memory ceiling for
//! about six seconds at 05:31Z: ten of the commitment extractor's outbound
//! email listings (`MATCH (n:Alder {nodeType: 'email', userId:
//! $userId}) WHERE .. WITH n ORDER BY .. DESC LIMIT $limit RETURN n.nodeId,
//! n.subject, n.content, n.rawData, ..`) each read the label's `rawData`
//! whole, about 1 GB of email bodies, to return 50 rows: the stage's walk
//! read what its continuation reads of the survivors (ledger L-2318) over
//! every member and kept it. The inbox page (`.. RETURN n.nodeId, n.subject,
//! n.rawData, .. ORDER BY n.chestnutKnot DESC LIMIT $limit`) held 1.2 GB on
//! its meter the same way: the projection read its items over the survivors
//! before the page, widened to the label whole (fix 78).
//!
//! On a page of at most 1,024 rows a column that would be wide read whole
//! (here past 1 MiB, `Graph::set_wide_column_bytes`) is read for the page's
//! rows alone: the stage whose continuation reads one hydrates its survivors
//! from their records, and the projection reads a plain property item that
//! nothing else reads after the ORDER BY and the LIMIT. A narrow column, a
//! larger page, or none, reads as it did. Every answer here is the general
//! path's.

use std::collections::BTreeMap;
use std::sync::Mutex;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt, take_kept_columns};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The kept-column tally is the process's: one test of this file at a time.
static KEPT: Mutex<()> = Mutex::new(());

const LATE: &str = "interp.columnar projection read its items' properties for the page's rows alone";
const LEFT: &str = "interp.columnar stage left its continuation's columns unread for a page's survivors";
const BOUND: &str = "interp.columnar stage bound a survivor from its label's columns";
const STAGES: &str = "interp.columnar stages";
const PROJECTIONS: &str = "interp.recogniser claimed: a columnar projection";

fn counted(g: &Graph, src: &str, p: BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_stmt(g, &q, p));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c)
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// What the general path answers: the columnar paths off for the one run.
fn truth(g: &Graph, src: &str, p: BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    g.set_columnar_scans(false);
    let rows = counted(g, src, p).0;
    g.set_columnar_scans(true);
    rows
}

/// The properties of `label` kept as columns since the last take.
fn kept(label: &str) -> Vec<String> {
    take_kept_columns().0.into_iter().filter(|k| k.label == label).map(|k| k.prop).collect()
}

/// 3,000 emails, three in five one user's, three in four outbound, each with
/// an 8 KB body: a 24 MB column of bodies, wide past the 1 MiB set here, and
/// narrow ones of the rest.
fn mailbox() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_wide_column_bytes(1 << 20);
    counted(&g, "CREATE INDEX udn_user IF NOT EXISTS FOR (n:Alder) ON (n.userId)", BTreeMap::new());
    let body = Value::Str("x".repeat(8_000));
    for lo in (0..3_000).step_by(500) {
        counted(
            &g,
            &format!(
                "UNWIND range({lo}, {}) AS i CREATE (:Alder {{nodeType: 'email', \
                 userId: CASE WHEN i % 5 < 3 THEN 'u1' ELSE 'u' + toString(i % 7) END, \
                 direction: CASE WHEN i % 4 <> 3 THEN 'outbound' ELSE 'inbound' END, \
                 sentAt: '2026-11-' + toString(10 + i % 5) + 'T00:' + toString(10 + i % 50) + ':' + toString(10 + i % 41) + 'Z', \
                 nodeId: 'e' + toString(i), subject: 's' + toString(i), content: 'c' + toString(i), \
                 rawData: $body + toString(i), toAddresses: ['a' + toString(i % 3) + '@b.c'], chestnutKnot: (i * 7919) % 1000}})",
                lo + 499
            ),
            BTreeMap::from([("body".to_string(), body.clone())]),
        );
    }
    g
}

/// The commitment extractor's listing.
const LISTING: &str = "MATCH (n:Alder {nodeType: 'email', userId: $userId})
       WHERE n.direction = 'outbound'
         AND datetime(coalesce(n.sentAt, n.createdAt, '1970-01-01T00:00:00Z')) >= datetime($sinceIso)
       WITH n
       ORDER BY datetime(coalesce(n.sentAt, n.createdAt, '1970-01-01T00:00:00Z')) DESC, n.nodeId
       LIMIT toInteger($limit)
       RETURN n.nodeId AS nodeId, n.subject AS subject, n.content AS content,
              n.rawData AS rawData, n.toAddresses AS toAddresses,
              toString(coalesce(n.sentAt, n.createdAt)) AS sentAt";

fn listing(limit: f64) -> BTreeMap<String, Value> {
    BTreeMap::from([
        ("userId".to_string(), Value::Str("u1".into())),
        ("sinceIso".to_string(), Value::Str("2026-11-11T00:00:00Z".into())),
        ("limit".to_string(), Value::Float(limit)),
    ])
}

/// The inbox page (personalization.ts:3676), its WHERE cut to what these
/// emails carry. `__ORDER__` and `__ITEMS__` vary it.
const INBOX: &str = "MATCH (n:Alder {nodeType: 'email', userId: $userId})
         WHERE n.direction = 'inbound' AND n.sentAt > $since
         RETURN __DISTINCT__ n.nodeId AS id, n.subject AS subject, n.rawData AS rawData,
                coalesce(n.sentAt, n.createdAt) AS receivedAt, n.chestnutKnot AS chestnutKnot,
                n.toAddresses AS toAddresses
         __ORDER__";

fn inbox(distinct: bool, order: &str) -> String {
    INBOX.replace("__DISTINCT__", if distinct { "DISTINCT" } else { "" }).replace("__ORDER__", order)
}

fn inbox_params() -> BTreeMap<String, Value> {
    BTreeMap::from([
        ("userId".to_string(), Value::Str("u1".into())),
        ("since".to_string(), Value::Str("2026-11-11".into())),
    ])
}

/// THE LISTING'S PAGE reads no body but its own fifty: no column of the
/// continuation's wide properties is kept, and the rows are the general
/// path's.
#[test]
fn a_stage_page_reads_its_survivors_and_keeps_no_wide_column() {
    let _one = KEPT.lock().unwrap_or_else(|e| e.into_inner());
    let g = mailbox();
    let _ = take_kept_columns();
    let (rows, c) = counted(&g, LISTING, listing(50.0));
    assert_eq!(rows.len(), 50);
    assert_eq!(count(&c, STAGES), 1, "{c:#?}");
    assert_eq!(count(&c, LEFT), 1, "{c:#?}");
    assert_eq!(count(&c, BOUND), 0, "{c:#?}");
    let kept = kept("Alder");
    for wide in ["rawData", "content", "subject", "toAddresses"] {
        assert!(!kept.contains(&wide.to_string()), "{wide} kept: {kept:?}");
    }
    assert_eq!(rows, truth(&g, LISTING, listing(50.0)));
}

/// A PAGE PAST 1,024 ROWS binds its survivors from the columns its walk
/// reads and keeps (ledger L-2318, the story rankings' 25,000); a small page
/// after it still reads its own survivors' records for the wide column; and
/// a small page whose continuation reads narrow columns alone binds from
/// them.
#[test]
fn a_large_page_or_a_narrow_continuation_binds_its_survivors_from_columns() {
    let _one = KEPT.lock().unwrap_or_else(|e| e.into_inner());
    let g = mailbox();
    let _ = take_kept_columns();
    let (rows, c) = counted(&g, LISTING, listing(2_000.0));
    let survivors = rows.len() as u64;
    assert!(survivors > 50, "{survivors}");
    assert_eq!(count(&c, LEFT), 0, "{c:#?}");
    assert_eq!(count(&c, BOUND), survivors, "{c:#?}");
    assert!(kept("Alder").contains(&"rawData".to_string()));
    assert_eq!(rows, truth(&g, LISTING, listing(2_000.0)));
    let (rows, c) = counted(&g, LISTING, listing(50.0));
    assert_eq!(count(&c, LEFT), 1, "{c:#?}");
    assert_eq!(count(&c, BOUND), 0, "{c:#?}");
    assert_eq!(rows, truth(&g, LISTING, listing(50.0)));
    let narrow = LISTING.replace(
        "RETURN n.nodeId AS nodeId, n.subject AS subject, n.content AS content,\n              n.rawData AS rawData, n.toAddresses AS toAddresses,",
        "RETURN n.nodeId AS nodeId, n.subject AS subject, n.content AS content, n.toAddresses AS toAddresses,",
    );
    assert_ne!(narrow, LISTING);
    let (rows, c) = counted(&g, &narrow, listing(50.0));
    assert_eq!(count(&c, LEFT), 0, "{c:#?}");
    assert_eq!(count(&c, BOUND), 50, "{c:#?}");
    assert_eq!(rows, truth(&g, &narrow, listing(50.0)));
}

/// THE INBOX PAGE reads its items' bodies for its thirty rows alone, after
/// the ORDER BY and the LIMIT: no body column is kept, and the rows are the
/// general path's, with a SKIP too.
#[test]
fn a_projection_page_reads_its_items_for_its_rows_alone() {
    let _one = KEPT.lock().unwrap_or_else(|e| e.into_inner());
    let g = mailbox();
    for order in [
        "ORDER BY n.chestnutKnot DESC, n.nodeId LIMIT toInteger(30)",
        "ORDER BY chestnutKnot DESC, id SKIP 7 LIMIT 30",
    ] {
        let _ = take_kept_columns();
        let src = inbox(false, order);
        let (rows, c) = counted(&g, &src, inbox_params());
        assert_eq!(rows.len(), 30, "{order}");
        assert_eq!(count(&c, PROJECTIONS), 1, "{order}: {c:#?}");
        assert_eq!(count(&c, LATE), 1, "{order}: {c:#?}");
        let kept = kept("Alder");
        assert!(!kept.contains(&"rawData".to_string()), "{order}: {kept:?}");
        assert_eq!(rows, truth(&g, &src, inbox_params()), "{order}");
    }
}

/// Where a late read would not save a read, or would change what is
/// computed before the page, the items are read as before: an ORDER BY on
/// the item's alias, a DISTINCT, a page past 1,024 rows, a property the
/// WHERE reads too, a narrow column, and a LIMIT with no ORDER BY (it stops
/// at its rows). Every answer is the general path's, the unordered one's
/// rows each the general path's row for its id.
#[test]
fn an_item_is_read_before_the_page_where_it_must_be() {
    let _one = KEPT.lock().unwrap_or_else(|e| e.into_inner());
    let g = mailbox();
    let head = "MATCH (n:Alder {nodeType: 'email', userId: $userId}) WHERE n.direction = 'inbound' AND n.sentAt > $since";
    let cases = [
        format!("{head} RETURN n.rawData AS rawData ORDER BY rawData DESC LIMIT 30"),
        format!("{head} RETURN DISTINCT n.nodeId AS id, n.rawData AS rawData ORDER BY id LIMIT 30"),
        inbox(false, "ORDER BY chestnutKnot DESC, id LIMIT 1100"),
        "MATCH (n:Alder {nodeType: 'email', userId: $userId}) WHERE n.direction = 'inbound' \
         AND n.sentAt > $since AND n.rawData STARTS WITH 'x' RETURN n.nodeId AS id, n.rawData AS rawData \
         ORDER BY n.chestnutKnot DESC, id LIMIT 30"
            .to_string(),
    ];
    for src in &cases {
        let (rows, c) = counted(&g, src, inbox_params());
        assert_eq!(count(&c, LATE), 0, "{src}: {c:#?}");
        assert_eq!(rows, truth(&g, src, inbox_params()), "{src}");
    }
    // A LIMIT with no ORDER BY: any thirty survivors, read as before.
    let (rows, c) = counted(&g, &inbox(false, "LIMIT 30"), inbox_params());
    assert_eq!(rows.len(), 30);
    assert_eq!(count(&c, LATE), 0, "{c:#?}");
    let all = truth(&g, &inbox(false, ""), inbox_params());
    for row in &rows {
        assert!(all.contains(row), "{row:?}");
    }
    // Narrow items: read from their columns before the page, as they were.
    let src = format!("{head} RETURN n.nodeId AS id, n.subject AS subject ORDER BY n.chestnutKnot DESC LIMIT 30");
    let (rows, c) = counted(&g, &src, inbox_params());
    assert_eq!(count(&c, LATE), 0, "{c:#?}");
    assert_eq!(rows, truth(&g, &src, inbox_params()));
}
