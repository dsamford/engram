//! What a server keeps for SPEED by a budget, the block cache, the property
//! columns and the relationship values, is sized from the memory it may use,
//! each beside the others: a block cache of one size whatever the ceiling was
//! twice a container of 2 GiB. From 16 GiB up the figures are the engine's own.
//! The adjacency tables have no budget together, and are said by a gauge.

use engram_graph::MemoryReport;
use engram_server::{
    KeptForSpeed, ServerConfig, auto_paged_cache_mb, auto_prop_column_bytes, derive_projection_bytes, derive_statement_cache_bytes,
    derive_unsent_audit_bytes, kept_for_speed, kept_for_speed_said, note_kept_for_speed, small_ceiling_said,
};

const MIB: u64 = 1 << 20;

/// The ceiling, then the block cache, the columns and the relationship values,
/// all in MiB.
type Line = (u64, u64, u64, u64);
const TABLE: [Line; 9] = [
    (512, 128, 32, 32),
    (1_024, 256, 64, 64),
    (2_048, 512, 128, 128),
    (4_096, 1_024, 256, 256),
    (8_192, 2_048, 512, 512),
    (16_384, 4_096, 1_024, 1_024),
    (24_576, 4_096, 1_024, 1_024),
    (32_768, 4_096, 1_024, 1_024),
    (65_536, 4_096, 1_024, 1_024),
];

fn of(line: Line) -> KeptForSpeed {
    KeptForSpeed {
        block_cache: line.1 * MIB,
        columns: line.2 * MIB,
        relationship_values: line.3 * MIB,
    }
}

#[test]
fn each_part_has_its_share_of_the_ceiling() {
    for line in TABLE {
        assert_eq!(kept_for_speed(Some(line.0 * MIB)), of(line), "a ceiling of {} MiB", line.0);
    }
    assert_eq!(kept_for_speed(None), of(TABLE[5]), "with no ceiling known, the figures of 16 GiB");
    // No step down as the ceiling grows.
    let mut before = kept_for_speed(Some(0));
    for mib in (0..40_000).step_by(37) {
        let now = kept_for_speed(Some(mib * MIB));
        assert!(now.block_cache >= before.block_cache && now.columns >= before.columns, "{mib} MiB: {now:?} after {before:?}");
        before = now;
    }
}

/// With the statement caches and the audit's records they are under three
/// fifths of a ceiling of 512 MiB, and under half of one of 1 GiB and more.
#[test]
fn together_they_leave_the_rest_room() {
    for line in TABLE {
        let (ceiling, k) = (line.0 * MIB, of(line));
        let all = k.block_cache + k.columns + k.relationship_values;
        let all = all + derive_statement_cache_bytes(ceiling) + derive_unsent_audit_bytes(ceiling);
        let most = if line.0 < 1_024 { 60 } else { 50 };
        assert!(all * 100 <= ceiling * most, "a ceiling of {} MiB: {} MiB is over {most} % of it", line.0, all / MIB);
        let kept = kept_for_speed(Some(ceiling));
        assert!(kept.block_cache * 4 <= ceiling, "the block cache alone is over a quarter of {} MiB", line.0);
    }
}

/// The projections of graph algorithms are kept to a sixteenth, on however large a
/// machine, and with them the parts leave well over a third of the smallest.
#[test]
fn the_projections_kept_have_a_sixteenth_beside_them() {
    for (gib, mib) in [(2, 128), (8, 512), (16, 1_024), (64, 4_096), (140, 8_960), (512, 32_768)] {
        assert_eq!(derive_projection_bytes(Some(gib << 30)), mib * MIB, "of {gib} GiB");
    }
    assert_eq!(derive_projection_bytes(None), 1_024 * MIB, "with no ceiling known, the figure of 16 GiB");
    for (mib, most) in [(512, 63), (1_024, 54), (2_048, 54), (8_192, 54), (16_384, 54)] {
        let ceiling = mib * MIB;
        let k = kept_for_speed(Some(ceiling));
        let all = k.block_cache + k.columns + k.relationship_values + derive_projection_bytes(Some(ceiling));
        let all = all + derive_statement_cache_bytes(ceiling) + derive_unsent_audit_bytes(ceiling);
        assert!(all * 100 <= ceiling * most, "a ceiling of {mib} MiB: {} MiB is over {most} % of it", all / MIB);
    }
}

/// `--memory-max-mb` below what the platform gives sizes them all, and the
/// server says each as it stands: the default's, or a flag's own.
#[test]
fn a_named_ceiling_sizes_them_and_a_flag_is_said_as_given() {
    // No host these tests run on has less.
    let named = Some(1_024);
    assert_eq!(auto_paged_cache_mb(named), 256, "the block cache of a server held to 1 GiB");
    assert_eq!(auto_prop_column_bytes(named) as u64, 64 * MIB);
    let cfg = ServerConfig { memory_max_mb: named, ..ServerConfig::default() };
    let said = kept_for_speed_said(Some(auto_paged_cache_mb(named)), &cfg);
    for figure in [
        "a block cache of 256 MiB",
        "64 MiB of property columns",
        "64 MiB of relationship property values",
        "64 MiB of graph algorithms' projections",
    ] {
        assert!(said.contains(figure), "{figure} is not in: {said}");
    }
    let cfg = ServerConfig { prop_column_budget_mb: Some(700), ..cfg };
    let said = kept_for_speed_said(None, &cfg);
    assert!(said.contains("no block cache") && said.contains("700 MiB of property columns"), "{said}");
}

#[test]
fn a_server_under_a_gibibyte_says_that_it_is_not_promised() {
    let said = small_ceiling_said(512 * MIB).expect("said at 512 MiB");
    assert!(said.contains("512 MiB") && said.contains("not promised") && said.contains("starts all the same"), "{said}");
    assert!(!said.contains('\n'), "one line: {said}");
    assert!(small_ceiling_said(1_024 * MIB - 1).is_some());
    assert_eq!(small_ceiling_said(1_024 * MIB), None);
    assert_eq!(small_ceiling_said(65_536 * MIB), None);
}

/// The one test of this file that sets the process's gauges.
#[test]
fn the_gauges_say_what_the_parts_hold_together_and_the_most_they_have() {
    use engram_server::counters::{MEMORY_KEPT_FOR_SPEED_BYTES as HELD, MEMORY_KEPT_FOR_SPEED_HIGHEST_BYTES as HIGHEST};
    let load = |g: &std::sync::atomic::AtomicU64| g.load(std::sync::atomic::Ordering::SeqCst);
    // The columns' figure holds the relationship values', which are not added again.
    let report = |adjacency: usize, columns: usize| MemoryReport {
        adjacency_bytes: adjacency - 5,
        adjacency_allocated_bytes: adjacency,
        prop_column_bytes: columns,
        rel_prop_bytes: columns / 2,
        kept_projection_bytes: 1,
        membership_bytes: 1 << 40,
        ..MemoryReport::default()
    };
    note_kept_for_speed(&report(70, 30), 1_000);
    assert_eq!((load(&HELD), load(&HIGHEST)), (1_101, 1_101));
    note_kept_for_speed(&report(7, 3), 100);
    assert_eq!((load(&HELD), load(&HIGHEST)), (111, 1_101), "the most is let go of with what is held");
}
