//! THE COUNTS OF COMMITS STEPPED OUT OF STAMP ORDER, AND OF THE COLUMN NOTES THEY LEAVE, ARE THE ENGINE'S (ledger
//! L-2545).
//!
//! Four counts say what a commit's step out of the order of the stamps did: the commits that stepped after a
//! later-stamped commit of their graph, the commits that began publishing beside another, the notes a column fold
//! passed over for a later-stamped note of their node, and the notes a fold read again because the column had folded
//! a later-stamped one. The engine counts each in a static of `engram_graph::counters`, and the exposition must read
//! that static, not one of the same name that nothing moves: every_counter_is_exported.rs matches a declared counter
//! to the exposition by its name alone. This test moves each static by its own amount and reads the exposition's
//! sample.
//!
//! One test in a binary of its own: the counts are the process's, and nothing else here moves them.

use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;

use engram_graph::counters;
use engram_server::metrics::render;
use engram_store::Store;

/// Each metric, the static it reads, and what this test moves it by.
const METRICS: [(&str, &AtomicU64, u64); 4] = [
    ("engram_commits_stepped_out_of_stamp_order_total", &counters::COMMITS_STEPPED_OUT_OF_STAMP_ORDER, 3),
    ("engram_commits_published_beside_another_total", &counters::COMMITS_PUBLISHED_BESIDE_ANOTHER, 5),
    (
        "engram_property_column_notes_older_than_the_held_note_total",
        &counters::PROP_COLUMN_NOTES_OLDER_THAN_THE_HELD_NOTE,
        7,
    ),
    (
        "engram_property_column_notes_read_again_past_the_folded_stamp_total",
        &counters::PROP_COLUMN_NOTES_READ_AGAIN_PAST_THE_FOLDED_STAMP,
        11,
    ),
];

/// The value of `metric`'s one sample in `text`.
fn sample(text: &str, metric: &str) -> u64 {
    let samples: Vec<u64> = text
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.strip_prefix(metric)?.strip_prefix(' '))
        .map(|v| v.parse().unwrap_or_else(|e| panic!("{metric}'s sample `{v}` is not a count: {e}")))
        .collect();
    match samples.as_slice() {
        [v] => *v,
        other => panic!("{metric} has {} samples in the exposition, not one: {other:?}", other.len()),
    }
}

#[test]
fn each_count_of_a_step_out_of_stamp_order_is_exported_from_the_engines_static() {
    let store = Store::new();
    let before = render(Some(&store));
    for (metric, _, _) in METRICS {
        assert!(
            before.contains(&format!("# HELP {metric} ")) && before.contains(&format!("# TYPE {metric} counter")),
            "{metric} is not exported as a counter with its help"
        );
    }
    let was: Vec<u64> = METRICS.iter().map(|(metric, _, _)| sample(&before, metric)).collect();
    for (_, count, by) in METRICS {
        count.fetch_add(by, Relaxed);
    }
    let after = render(Some(&store));
    for ((metric, _, by), was) in METRICS.iter().zip(was) {
        assert_eq!(
            sample(&after, metric),
            was + by,
            "{metric} did not rise by the {by} its engine static rose by: the exposition reads another count"
        );
    }
}
