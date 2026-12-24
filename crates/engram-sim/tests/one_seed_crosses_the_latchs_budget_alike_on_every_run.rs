//! The commit latch's budget of time, crossed through the virtual clock a
//! simulation gives its store (ledger L-2522): one seed's two runs make the
//! same readings of the same clock, refuse at the same one, and move the
//! store's refusal counters alike. Each run holds the lock every seed's run
//! holds, so the counters' rise over it is its own.

use std::collections::BTreeSet;

use engram_sim::latch_budget_run;

#[test]
fn one_seed_crosses_the_latchs_budget_alike_on_every_run() {
    let mut readings = BTreeSet::new();
    for seed in (1..=16).chain([424_242]) {
        let a = latch_budget_run(seed);
        let b = latch_budget_run(seed);
        assert_eq!(a, b, "seed {seed}: one seed, two runs");
        assert!(a.refused, "seed {seed}: the clocked commit was refused: {a:?}");
        assert!(a.unclocked_committed, "seed {seed}: the store given no clock committed: {a:?}");
        assert_eq!(
            (a.past_the_budget, a.past_the_cap),
            (1, 0),
            "seed {seed}: counted once by the budget and never by the cap: {a:?}"
        );
        assert!(a.readings.len() >= 2, "seed {seed}: refused at a reading after the first: {a:?}");
        readings.insert(a.readings);
    }
    assert!(readings.len() > 1, "the seed moves the clock: {readings:?}");
}
