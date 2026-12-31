//! `lat*` gathers a place for each posting of each word that begins so, before it answers. It tells of them as it goes,
//! and ends where it is told to.

use engram_key::{KeyPrefix, Kind, Namespace, Partition, Realm};
use engram_store::fulltext::query::read;
use engram_store::term::{Asking, DocChange, FieldContent, Pace, TermIndex};
use engram_store::{PropertyId, Store};

const DOCS: u32 = 6_000;

fn index() -> TermIndex {
    let store = Store::new();
    let group = KeyPrefix { realm: Realm(1), namespace: Namespace(1), kind: Kind::NODE, partition: Partition(1) };
    let mut index = TermIndex::build_over(&store, &group, vec![PropertyId(7)], store.now_ts(), Vec::new());
    // In parts: a change of more documents than one overlay holds is declined.
    for part in (0..DOCS).collect::<Vec<_>>().chunks(500) {
        let changes = part
            .iter()
            .map(|n| {
                let content = Some(FieldContent::of(&format!("lat{n} late")));
                (n.to_be_bytes().to_vec(), DocChange { fields: vec![(0, content)], whole: true, gone: false })
            })
            .collect();
        index = index.with_changes(&changes, 0).expect("carried on");
    }
    index
}

#[test]
fn what_a_beginning_gathers_is_told_and_can_be_ended() {
    let index = index();
    let names = ["text".to_string()];
    let asked = read::<()>("lat* AND lat7*", None, &mut Pace::new(&mut |_| Ok(()))).expect("read").expect("asks");
    let asking = Asking::of::<()>(&asked, &names, &mut Pace::new(&mut |_| Ok(()))).expect("made");
    let mut most = 0;
    let hits = index
        .asked_held::<()>(&asking, Some(10), &mut |_, _| Ok(None), &mut Pace::new(&mut |held| {
            most = most.max(held);
            Ok(())
        }))
        .expect("answered");
    assert_eq!(hits.len(), 10);
    // Two words of each document begin so.
    let least = 2 * u64::from(DOCS) * std::mem::size_of::<&[u8]>() as u64;
    assert!(most >= least, "{least} bytes and more were gathered, and {most} told");

    let mut looks = 0;
    let ended = index.asked_held(&asking, Some(10), &mut |_, _| Ok(None), &mut Pace::new(&mut |_| {
        looks += 1;
        if looks > 2 { Err("enough") } else { Ok(()) }
    }));
    assert_eq!((ended, looks), (Err("enough"), 3), "it went on after it was told to end");
}
