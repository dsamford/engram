//! How a realm's part of one budget is shared among its open graphs: by what
//! each holds, so a second database costs the first one next to nothing while
//! it is empty.
//!
//! Each graph has a floor, so a new one can work: the floors of all together
//! are a sixteenth of the realm's part, or one for each where that is more: a
//! share of nothing would switch its structures off. The rest goes by weight. So the
//! largest may have all but the others' floors, two that hold as much have
//! half each, and nothing a tenant opens or fills gives its realm more than
//! its part.
//!
//! A share moves to where it belongs in steps: one that falls by more than a
//! quarter falls a quarter at a time, and a graph whose share grows is given
//! what the others have given up, never more than is there.

/// The floors of a realm's graphs, together, are this part of its budget.
const FLOORS: usize = 16;

/// The floor of each of `n` graphs that share `whole`.
fn floor_of(whole: usize, n: usize) -> usize {
    (whole / FLOORS / n).max(usize::from(whole >= n))
}

/// Where the shares of `whole` belong, for graphs that hold `weights`: one
/// whose weight is not known is taken for as heavy as the heaviest.
pub(super) fn by_weight(whole: usize, weights: &[Option<u64>]) -> Vec<usize> {
    let n = weights.len().max(1);
    let floor = floor_of(whole, n);
    let rest = whole - floor * n;
    let most = weights.iter().flatten().copied().max().unwrap_or(1);
    let mut weights: Vec<u128> = weights.iter().map(|w| u128::from(w.unwrap_or(most))).collect();
    if weights.iter().all(|w| *w == 0) {
        weights.fill(1);
    }
    let sum: u128 = weights.iter().sum::<u128>().max(1);
    let mut shares: Vec<usize> = weights.iter().map(|w| floor + (rest as u128 * w / sum) as usize).collect();
    // What the divisions left over goes to the heaviest.
    let left = whole - shares.iter().sum::<usize>();
    if let Some((_, share)) = weights.iter().zip(&mut shares).max_by_key(|(w, _)| **w) {
        *share += left;
    }
    shares
}

/// The shares of `whole` to hand out now, to graphs that were handed `held`
/// last (`None`: not yet) and hold `weights`; and whether what they were
/// handed was more than `whole`, since the realm's own part fell: then each is
/// cut to its part at once. Together they are at most `whole`. Only where that
/// is less than one for each are they more: then each is one.
pub(super) fn handed(whole: usize, held: &[Option<usize>], weights: &[Option<u64>]) -> (Vec<usize>, bool) {
    // Off, and unbounded, are settings and no sizes.
    if whole == 0 || whole == usize::MAX {
        return (vec![whole; held.len()], true);
    }
    if whole <= held.len() {
        return (vec![1; held.len()], held.iter().flatten().any(|h| *h > 1));
    }
    let belongs = by_weight(whole, weights);
    let floor = floor_of(whole, held.len().max(1));
    let had: u128 = held.iter().flatten().map(|h| *h as u128).sum();
    let cut = had > whole as u128;
    let mut out: Vec<usize> = Vec::with_capacity(held.len());
    let (mut gives, mut wants) = (0u128, 0u128);
    for (belongs, held) in belongs.iter().zip(held) {
        let had = held.map(|h| if cut { (h as u128 * whole as u128 / had) as usize } else { h });
        let now = match had {
            Some(had) if had > *belongs => {
                let now = if *belongs as u128 * 4 >= had as u128 * 3 { *belongs } else { (*belongs).max(had - had / 4) };
                gives += (now - belongs) as u128;
                now
            }
            had => {
                let now = had.unwrap_or(0).max(floor).min(*belongs);
                wants += (belongs - now) as u128;
                now
            }
        };
        out.push(now);
    }
    let sum: u128 = out.iter().map(|s| *s as u128).sum();
    let whole = whole as u128;
    for (now, belongs) in out.iter_mut().zip(&belongs) {
        if *now > *belongs && sum > whole {
            // The rest have less than is theirs at the least: what falls
            // slowly gives them that at once, each by what it has over.
            let over = (*now - belongs) as u128;
            *now -= ((sum - whole) * over).div_ceil(gives) as usize;
        } else if *now < *belongs && sum < whole {
            let short = (belongs - *now) as u128;
            *now += if wants <= whole - sum { short } else { (whole - sum) * short / wants } as usize;
        }
    }
    (out, cut)
}

#[cfg(test)]
mod tests {
    use super::*;

    const WHOLE: usize = 64 << 20;

    #[test]
    fn a_hundred_graphs_of_which_one_holds_something_leave_it_nine_tenths() {
        let mut weights = vec![Some(0); 100];
        weights[0] = Some(5_000_000);
        let shares = by_weight(WHOLE, &weights);
        assert!(shares[0] >= WHOLE / 10 * 9, "ninety-nine empty graphs leave the first {} of {WHOLE}", shares[0]);
        assert!(shares[1..].iter().all(|s| *s >= WHOLE / FLOORS / 100), "a new graph has no room to work in");
        assert_eq!(shares.iter().sum::<usize>(), WHOLE, "the shares are not the realm's part");
    }

    #[test]
    fn shares_go_by_weight_and_together_are_the_whole() {
        for weights in [
            vec![Some(7)],
            vec![None],
            vec![Some(0), Some(0)],
            vec![Some(9), Some(9)],
            vec![Some(9), None],
            vec![Some(u64::MAX), Some(u64::MAX), Some(1)],
        ] {
            let shares = by_weight(WHOLE, &weights);
            assert_eq!(shares.iter().sum::<usize>(), WHOLE, "{weights:?}: {shares:?}");
            if weights.len() == 2 {
                assert_eq!(shares, [WHOLE / 2; 2], "{weights:?}: two that hold as much have half each");
            }
        }
        let shares = by_weight(WHOLE, &[Some(3), Some(1)]);
        assert!(shares[0] > 2 * shares[1] && shares[0] < 3 * shares[1], "{shares:?}");
    }

    /// From any shares to those that belong: never together past the whole on
    /// the way, none falling by more than a quarter beside what the others'
    /// floors take, and there in the end.
    #[test]
    fn shares_move_in_steps_and_never_past_the_whole() {
        for (mut held, weights) in [
            (vec![Some(WHOLE), None], vec![Some(1_000), Some(1_000)]),
            (vec![Some(WHOLE), None], vec![Some(10), Some(1_000_000)]),
            (vec![Some(WHOLE / 2), Some(WHOLE / 2), None], vec![Some(0), Some(1_000), Some(1_000)]),
        ] {
            for step in 0..40 {
                let before = held.clone();
                let (now, cut) = handed(WHOLE, &held, &weights);
                assert!(!cut);
                assert!(now.iter().sum::<usize>() <= WHOLE, "step {step}: the realm has more than its part: {now:?}");
                for (was, now) in before.iter().zip(&now) {
                    let least = was.map_or(0, |w| (w - w / 4).saturating_sub(WHOLE / FLOORS));
                    assert!(*now >= least, "step {step}: a share fell by more than a quarter: {was:?} to {now}");
                }
                assert!(now.iter().all(|s| *s >= WHOLE / FLOORS / now.len()), "step {step}: a graph is under its floor: {now:?}");
                held = now.into_iter().map(Some).collect();
            }
            let belongs = by_weight(WHOLE, &weights);
            for (is, belongs) in held.iter().flatten().zip(&belongs) {
                assert!(is.abs_diff(*belongs) <= weights.len(), "{held:?} is not {belongs:?}");
            }
        }
    }

    #[test]
    fn a_realms_part_that_falls_is_cut_at_once() {
        let held = [Some(WHOLE - 1_000), Some(1_000)];
        let (now, cut) = handed(WHOLE / 8, &held, &[Some(1_000_000), Some(0)]);
        assert!(cut && now.iter().sum::<usize>() <= WHOLE / 8, "{now:?}");
        assert_eq!(handed(0, &held, &[None, None]).0, [0, 0]);
        assert_eq!(handed(usize::MAX, &held, &[None, None]).0, [usize::MAX; 2]);
        assert_eq!(handed(3, &[None; 5], &[None; 5]).0, [1; 5], "a budget that is set was switched off");
    }

    /// However little there is to share, no graph is given nothing, and one that
    /// is heavy has no more for that than the others leave.
    #[test]
    fn a_small_part_is_shared_without_nothing_and_without_more_than_there_is() {
        for whole in 1..100 {
            for weights in [vec![None; 5], vec![Some(9), Some(0), Some(0), Some(0), Some(0)], vec![Some(0), Some(3), Some(9)]] {
                let n = weights.len();
                for first in [None, Some(1), Some(7), Some(1_000)] {
                    let mut held = vec![None; n];
                    held[0] = first;
                    for step in 0..20 {
                        let now = handed(whole, &held, &weights).0;
                        assert!(now.iter().all(|s| *s > 0), "{whole} for {weights:?}, step {step}: switched off: {now:?}");
                        let sum = now.iter().sum::<usize>();
                        assert!(sum <= whole.max(n), "{whole} for {weights:?}, step {step}: more than there is: {now:?}");
                        held = now.into_iter().map(Some).collect();
                    }
                }
            }
        }
    }
}
