//! A set of nodes answers for each id as the list it was made of does, whether
//! its ids lie close together or far apart, in any order and with repeats.

use std::collections::BTreeSet;

use engram_graph::far_ends::NodeSet;
use engram_graph::planner_cost::Probed;

/// The next of a fixed run of numbers.
fn next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[test]
fn a_set_answers_as_its_list_does() {
    let mut s = 7;
    for case in 0..300u64 {
        let (many, span) = (next(&mut s) % 200, [1, 40, 5_000, u64::MAX][(case % 4) as usize]);
        let from = if span == u64::MAX { 0 } else { next(&mut s) % 1_000 };
        let list: Vec<u64> = (0..many).map(|_| from + next(&mut s) % span).collect();
        let held: BTreeSet<u64> = list.iter().copied().collect();
        let set = NodeSet::of(list.clone());
        assert_eq!(set.ids().to_vec(), held.iter().copied().collect::<Vec<u64>>(), "case {case}");
        assert_eq!((set.len(), set.is_empty()), (held.len(), held.is_empty()));
        let near = held.iter().flat_map(|id| [id.wrapping_sub(1), *id, id.wrapping_add(1), id ^ 64]);
        for id in near.chain([0, 1, 63, 64, u64::MAX]).chain((0..50).map(|_| next(&mut s) % span)) {
            assert_eq!(set.contains(id), held.contains(&id), "case {case}: the set and its list differ on {id}");
        }
        let other: Vec<u64> = (0..many / 2).map(|_| from + next(&mut s) % span).collect();
        let both: Vec<u64> = other.iter().copied().collect::<BTreeSet<u64>>().intersection(&held).copied().collect();
        assert_eq!(set.and(&NodeSet::of(other)).ids().to_vec(), both, "case {case}: those both hold");
    }
}

#[test]
fn a_set_is_held_as_bits_only_where_they_take_no_more_room() {
    assert_eq!(NodeSet::of((0..1_000).collect()).probed(), Probed::Bits);
    assert_eq!(NodeSet::of((0..1_000).map(|i| i * 63).collect()).probed(), Probed::Bits);
    assert_eq!(
        NodeSet::of((0..1_000).map(|i| i * 65).collect()).probed(),
        Probed::Sorted(1_000),
        "bits took more room than the ids"
    );
    assert_eq!(NodeSet::of(vec![3, u64::MAX]).probed(), Probed::Sorted(2));
}
