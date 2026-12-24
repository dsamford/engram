//! The block cache giving way to statements (ledger L-2534), a seeded mix
//! of borrowers and a runaway: one seed's two runs refuse the same
//! statements at the same holdings and leave the cache at the same target;
//! no statement is refused while what statements hold fits in the pool with
//! the cache's room in it and what they hold past their equal shares within
//! half that room; once the runaway takes the pool past what the cache will
//! give, the work-conserving share refuses one statement, the largest
//! excess, with the pool holding more than the cache had given. Each run
//! holds the lock every seed's run holds, so the counters' rise over it is
//! its own.

use std::collections::BTreeSet;

use engram_sim::cache_gives_way_run;

#[test]
fn one_seed_gives_the_cache_way_to_statements_alike_on_every_run() {
    let mut mixes = BTreeSet::new();
    for seed in (1..=8).chain([424_242]) {
        let a = cache_gives_way_run(seed);
        let b = cache_gives_way_run(seed);
        assert_eq!(a, b, "seed {seed}: one seed, two runs");
        assert!(a.refused_within.is_empty(), "seed {seed}: refused within the pool with the cache's room: {a:?}");
        assert_eq!(a.refused_past.len(), 1, "seed {seed}: past the pool, the share refused one statement: {a:?}");
        assert!(
            a.refused_past.iter().all(|&(_, holding, given)| holding >= given),
            "seed {seed}: refused with the pool holding less than the cache had given: {a:?}"
        );
        assert_eq!(a.pool_full_refusals, 1, "seed {seed}: counted once as the full pool's refusal: {a:?}");
        assert!(a.cuts > 0, "seed {seed}: the borrowers' sizings never cut the cache: {a:?}");
        assert_eq!(a.shortfall_mb, 0, "seed {seed}: a cut of a cache no reader held fell short: {a:?}");
        assert!(a.target_mb < a.room_mb + 64, "seed {seed}: the cache's target did not fall under what it held: {a:?}");
        assert_eq!(a.borrowed_after, 0, "seed {seed}: what the statements borrowed was still counted: {a:?}");
        mixes.insert(a.borrowers_mb);
    }
    assert!(mixes.len() > 1, "the seed moves the mix: {mixes:?}");
}
