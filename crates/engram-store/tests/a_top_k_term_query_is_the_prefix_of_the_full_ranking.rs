//! `TermIndex::query_top(q, Some(k))` is exactly the first `k` hits of
//! `TermIndex::query(q)`, in the same order, for every `k`.
//!
//! A full-text query with `{limit: k}` used to score and sort every match and
//! then keep a few. The top-k path selects the best `k` in linear time and
//! sorts only those; it is a faster route to the SAME answer, and this is the
//! proof, including ties (broken by body, as the full sort breaks them), `k`
//! of zero, and `k` past the end.

use engram_key::value::Tag;
use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::term::{Hit, TermIndex};
use engram_store::{PropertyId, Record, Store, StoredValue};

const TITLE: PropertyId = PropertyId(7);
const BODY: PropertyId = PropertyId(8);

fn group() -> KeyPrefix {
    KeyPrefix {
        realm: Realm(1),
        namespace: Namespace(1),
        kind: Kind::NODE,
        partition: Partition(1),
    }
}

fn string(s: &str) -> Vec<u8> {
    let mut out = vec![Tag::STRING.byte()];
    out.extend_from_slice(&(s.len() as u32).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    out
}

fn put(s: &Store, body: &[u8], title: &str, text: &str) {
    let mut r = Record::new();
    r.set(TITLE, string(title));
    r.set(BODY, string(text));
    s.put(&group(), body, StoredValue::Plain(r.encode()))
        .expect("row");
}

fn key(h: &Hit) -> (Vec<u8>, u64) {
    (h.body.clone(), h.score.to_bits())
}

#[test]
fn every_top_k_is_the_prefix_of_the_full_ranking() {
    let s = Store::new();
    let words = ["graph", "engine", "vector", "search", "index", "store"];
    let mut bodies = Vec::new();
    // Forty documents with a deterministic spread of term counts, including
    // exact duplicates, so several score ties are present.
    for i in 0..40u32 {
        let body = format!("doc{i:02}").into_bytes();
        let mut text = String::new();
        for (w, word) in words.iter().enumerate() {
            let n = (i as usize * (w + 3) + w) % 4;
            for _ in 0..n {
                text.push_str(word);
                text.push(' ');
            }
        }
        let title = if i % 7 == 0 { "graph engine" } else { "notes" };
        put(&s, &body, title, &text);
        bodies.push(body);
    }
    let idx = TermIndex::build_over(&s, &group(), vec![TITLE, BODY], s.now_ts(), bodies);
    for q in ["graph", "vector search", "graph engine index", "nothing-matches", "store store"] {
        let full = idx.query(q);
        let distinct: std::collections::BTreeSet<u64> =
            full.iter().map(|h| h.score.to_bits()).collect();
        if q == "graph" {
            assert!(distinct.len() < full.len(), "the corpus must contain ties");
        }
        for k in 0..=full.len() + 2 {
            let top = idx.query_top(q, Some(k));
            let want: Vec<_> = full.iter().take(k).map(key).collect();
            let got: Vec<_> = top.iter().map(key).collect();
            assert_eq!(got, want, "query `{q}`, k = {k}");
        }
        assert_eq!(
            idx.query_top(q, None).iter().map(key).collect::<Vec<_>>(),
            full.iter().map(key).collect::<Vec<_>>(),
            "no k is the full ranking"
        );
    }
}
