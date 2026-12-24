//! One tenant's entries are read without reading another's (the rev 275
//! review's minor 17): a change feed walked the whole shared log, so its cost
//! followed every other tenant's commits. `CommitLog::range_of` answers from
//! an index of each tenant's sequence numbers, released with the entries.

use engram_key::{Kind, Namespace, Partition, Realm};
use engram_log::{CommitLog, Op, RoutingHeader};

fn header(realm: u32, ns: u32, ts: u64) -> RoutingHeader {
    RoutingHeader {
        continues: false,
        realm: Realm(realm),
        namespace: Namespace(ns),
        kind: Kind::NODE,
        partition: Partition(0),
        op: Op::Put,
        commit_ts: ts,
    }
}

fn seqs(v: Vec<&engram_log::Entry>) -> Vec<u64> {
    v.into_iter().map(|e| e.seq).collect()
}

const ALL: usize = usize::MAX;

#[test]
fn a_tenants_range_holds_its_own_entries_and_nothing_else() {
    let mut log = CommitLog::new();
    // Realm 7 writes every third entry; realm 8 and realm 7's other
    // namespace the rest.
    for i in 0..30u64 {
        let (realm, ns) = match i % 3 {
            0 => (7, 1),
            1 => (8, 1),
            _ => (7, 2),
        };
        log.append(header(realm, ns, i + 1), vec![i as u8]);
    }
    let mine: Vec<u64> = (0..30).filter(|i| i % 3 == 0).collect();
    assert_eq!(seqs(log.range_of(Realm(7), Namespace(1), 0, 30, ALL, false)), mine);
    assert_eq!(seqs(log.range_of(Realm(7), Namespace(1), 4, 13, ALL, false)), vec![6, 9, 12]);
    assert_eq!(seqs(log.range_of(Realm(7), Namespace(1), 4, 13, 2, false)), vec![6, 9], "at most max, oldest first");
    assert_eq!(seqs(log.range_of(Realm(7), Namespace(1), 0, 30, 2, true)), vec![27, 24], "newest first");
    assert_eq!(seqs(log.range_of(Realm(9), Namespace(1), 0, 30, ALL, false)), Vec::<u64>::new(), "a tenant that wrote nothing");
    for e in log.range_of(Realm(7), Namespace(1), 0, 30, ALL, false) {
        assert_eq!((e.header.realm, e.header.namespace), (Realm(7), Namespace(1)));
        assert_eq!(e.payload, vec![e.seq as u8], "the entry at its own position");
    }

    // Released entries leave the index with the log.
    log.truncate_below(10);
    assert_eq!(seqs(log.range_of(Realm(7), Namespace(1), 0, 30, ALL, false)), vec![12, 15, 18, 21, 24, 27]);
    assert_eq!(seqs(log.range_of(Realm(8), Namespace(1), 0, 12, ALL, false)), vec![10]);
    log.append(header(7, 1, 31), vec![30]);
    assert_eq!(seqs(log.range_of(Realm(7), Namespace(1), 28, 40, ALL, false)), vec![30], "appends after a release");
    log.truncate_below(30);
    assert_eq!(seqs(log.range_of(Realm(8), Namespace(1), 0, 40, ALL, false)), Vec::<u64>::new(), "a tenant released whole");
    assert_eq!(seqs(log.range_of(Realm(7), Namespace(1), 0, 40, ALL, false)), vec![30]);
}

/// A tenant's count of its entries in a range is the length of its range,
/// read from the same index and visiting none of the entries: what a reader
/// sizes a build from one tenant's entries by before it reads one (ledger
/// L-1923's re-review). Released entries leave the count with the log.
#[test]
fn a_tenants_count_of_its_entries_is_its_ranges_length() {
    let mut log = CommitLog::new();
    for i in 0..30u64 {
        let (realm, ns) = match i % 3 {
            0 => (7, 1),
            1 => (8, 1),
            _ => (7, 2),
        };
        log.append(header(realm, ns, i + 1), vec![i as u8]);
    }
    for (from, to) in [(0, 30), (4, 13), (13, 4), (0, 0), (29, 100)] {
        for (realm, ns) in [(7, 1), (8, 1), (7, 2), (9, 1)] {
            assert_eq!(
                log.count_of(Realm(realm), Namespace(ns), from, to),
                log.range_of(Realm(realm), Namespace(ns), from, to, ALL, false).len() as u64,
                "realm {realm} namespace {ns}, {from}..{to}"
            );
        }
    }
    assert_eq!(log.count_of(Realm(7), Namespace(1), 0, 30), 10);
    log.truncate_below(10);
    assert_eq!(log.count_of(Realm(7), Namespace(1), 0, 30), 6, "released entries are still counted");
    assert_eq!(log.count_of(Realm(8), Namespace(1), 0, 12), 1);
}
