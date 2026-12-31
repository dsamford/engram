//! The memory line's figures are gauges (ledger L-2555).
//!
//! The line named the block cache, each derived structure and what it calls
//! unattributed, and was the only place they were: a series of any of them
//! was read out of the log line by line. Each is now a gauge, set at every
//! statistics report from the reading the line is written from, beside three
//! the line does not print, of the property columns: what their values hold
//! on the heap, what the aligned copies beside them are charged, and those
//! no statement has read within the hour. A scrape reads them and walks
//! nothing.

use engram_graph::{BuildsInFlight, MemoryReport};
use engram_server::{IndexCopies, SegmentAnchors, StatementsHeld};

const MB: usize = 1024 * 1024;

/// The sample of `name` in the exposition `text`.
fn gauge(text: &str, name: &str) -> u64 {
    text.lines()
        .find_map(|l| l.strip_prefix(name).and_then(|rest| rest.strip_prefix(' ')))
        .unwrap_or_else(|| panic!("the exposition has no sample of {name}"))
        .trim()
        .parse()
        .unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// EACH GAUGE READS THE LINE'S FIGURE, FROM THE SAME READING. Every figure
/// a few bytes past a whole MB, so a gauge that rounded, or read another
/// term, would differ from the line's figure or from the report's bytes.
/// What the line calls unattributed is summed here by hand, every term it
/// names, the larger where a term has two figures.
#[test]
fn each_gauge_reads_the_memory_lines_figure_from_the_same_reading() {
    let report = MemoryReport {
        adjacency_tables: 318,
        adjacency_bytes: 4_894 * MB + 17,
        adjacency_allocated_bytes: 5_120 * MB + 3,
        memberships: 457,
        membership_bytes: 210 * MB + 5,
        range_indexes: 12,
        range_index_bytes: 88 * MB + 9,
        prop_columns: 40,
        prop_column_bytes: 512 * MB + 11,
        rel_prop_bytes: 31 * MB + 7,
        prop_column_value_bytes: 300 * MB + 1,
        prop_column_aligned_bytes: 64 * MB + 2,
        prop_columns_unserved: 7,
        prop_column_unserved_bytes: 90 * MB + 3,
        vector_indexes: 2,
        vector_index_bytes: 700 * MB + 1,
        text_indexes: 3,
        text_index_bytes: 120 * MB + 2,
        degree_tables: 1,
        degree_table_bytes: 8 * MB,
        change_log_entries: 1_000,
        change_log_bytes: 33 * MB + 4,
        adjacency_snapshots: 5,
        adjacency_snapshot_bytes: 2 * MB,
        rel_populations: 2,
        rel_population_bytes: 150 * MB + 6,
        path_trees: 4,
        path_tree_bytes: 17 * MB + 5,
        known_ends: 6,
        known_end_bytes: 3 * MB + 8,
        algo_results: 2,
        algo_result_bytes: 9 * MB + 6,
        kept_projections: 2,
        kept_projection_bytes: 19 * MB + 7,
        embedding_models: 0,
        embedding_model_bytes: 0,
        cached_statements: 900,
        cached_statement_bytes: 41 * MB + 3,
        kept_identities: 70_000,
        kept_identity_bytes: 7 * MB + 9,
    };
    let building = BuildsInFlight {
        builds: 0,
        bytes: (40 * MB) as u64,
        measured: (60 * MB) as u64,
        declined: 0,
    };
    let held = StatementsHeld {
        statements: (640 * MB) as u64,
        running: 3,
        largest: (512 * MB) as u64,
        results: (24 * MB) as u64,
        transactions: (32 * MB) as u64,
        open: 2,
        let_go: (16 * MB) as u64,
        let_go_held: 1,
    };
    let copies = IndexCopies {
        copies: 2,
        bytes: (48 * MB) as u64,
        held_for_adoption: 1,
        held_for_adoption_bytes: (8 * MB) as u64,
    };
    let anchors = SegmentAnchors {
        filtered: 4,
        filter_bytes: (6 * MB) as u64,
        index_bytes: (5 * MB) as u64,
        resident_segments: 1,
        resident_bytes: (70 * MB) as u64,
        log_entries: 900,
        log_bytes: (20 * MB) as u64,
    };
    let (cache, rss) = (3_812 * MB + 13, 14_000 * MB + 7);
    let line = engram_server::memory_line_with(&report, (cache, 4_096 * MB), building, held, copies, anchors, rss, None);
    let figures = engram_server::memory_line_figures(&report, cache, building, held, copies, anchors, rss);
    figures.publish();
    let text = engram_server::metrics::render(None);
    let g = |name: &str| gauge(&text, name);
    let mb = |b: u64| b / MB as u64;

    // The figures the line prints, each the gauge's to the MB.
    for want in [
        format!("memory: cache {}/4096 MB", mb(g("engram_memory_block_cache_resident_bytes"))),
        format!(
            "adjacency {} MB in 318 table(s) ({} MB allocated)",
            mb(g("engram_memory_adjacency_bytes")),
            mb(g("engram_memory_adjacency_allocated_bytes"))
        ),
        format!("memberships {} MB in 457 label(s)", mb(g("engram_memory_membership_bytes"))),
        format!(
            "range indexes {} MB in {} index(es)",
            mb(g("engram_memory_range_index_bytes")),
            g("engram_memory_range_indexes")
        ),
        format!(
            "property columns {} MB in {} column(s)",
            mb(g("engram_memory_property_column_bytes")),
            g("engram_memory_property_columns")
        ),
        format!("vector indexes {} MB in 2", mb(g("engram_memory_vector_index_bytes"))),
        format!("text indexes {} MB in 3", mb(g("engram_memory_text_index_bytes"))),
        format!("relationship populations {} MB in 2", mb(g("engram_memory_relationship_population_bytes"))),
        format!("change logs {} MB", mb(g("engram_memory_change_log_bytes"))),
    ] {
        assert!(line.contains(&want), "the line does not print `{want}`, the gauges' figure: {line}");
    }
    assert!(
        line.ends_with(&format!("unattributed {} MB", mb(g("engram_memory_unattributed_bytes")))),
        "the line's unattributed is not the gauge's: {line}"
    );

    // Each gauge the reading's own bytes.
    let n = |b: usize| b as u64;
    for (name, want) in [
        ("engram_memory_block_cache_resident_bytes", n(cache)),
        ("engram_memory_adjacency_bytes", n(report.adjacency_bytes)),
        ("engram_memory_adjacency_allocated_bytes", n(report.adjacency_allocated_bytes)),
        ("engram_memory_membership_bytes", n(report.membership_bytes)),
        ("engram_memory_range_indexes", 12),
        ("engram_memory_range_index_bytes", n(report.range_index_bytes)),
        ("engram_memory_property_columns", 40),
        ("engram_memory_property_column_bytes", n(report.prop_column_bytes)),
        ("engram_memory_relationship_property_bytes", n(report.rel_prop_bytes)),
        ("engram_memory_property_column_value_bytes", n(report.prop_column_value_bytes)),
        ("engram_memory_property_column_aligned_bytes", n(report.prop_column_aligned_bytes)),
        ("engram_memory_property_columns_unserved", 7),
        ("engram_memory_property_column_unserved_bytes", n(report.prop_column_unserved_bytes)),
        ("engram_memory_relationship_population_bytes", n(report.rel_population_bytes)),
        ("engram_memory_vector_index_bytes", n(report.vector_index_bytes)),
        ("engram_memory_text_index_bytes", n(report.text_index_bytes)),
        ("engram_memory_change_log_bytes", n(report.change_log_bytes)),
    ] {
        assert_eq!(g(name), want, "{name} is not the reading's figure");
    }

    // Unattributed: the resident set less every term the line names, the
    // allocated adjacency and the measured builds being the larger.
    let attributed = cache
        + report.adjacency_allocated_bytes
        + report.membership_bytes
        + report.range_index_bytes
        + report.prop_column_bytes
        + 60 * MB
        + (640 + 24 + 32 + 16) * MB
        + (48 + 8) * MB
        + (6 + 5 + 70 + 20) * MB
        + report.vector_index_bytes
        + report.text_index_bytes
        + report.degree_table_bytes
        + report.change_log_bytes
        + report.adjacency_snapshot_bytes
        + report.rel_population_bytes
        + report.path_tree_bytes
        + report.known_end_bytes
        + report.algo_result_bytes
        + report.kept_projection_bytes
        + report.cached_statement_bytes
        + report.kept_identity_bytes;
    assert_eq!(g("engram_memory_unattributed_bytes"), n(rss - attributed));
    assert_eq!(figures.unattributed, n(rss - attributed));
}
