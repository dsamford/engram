//! The memory line names the derived-structure builds in flight (ledger
//! L-1972).
//!
//! It named the block cache and every published derived structure, and
//! called the rest of the process's memory unattributed. A build allocates
//! outside every published figure until it publishes, so on a loaded server the
//! line read 3.3 GB unattributed, then 10.5 GB five minutes later, with
//! every named figure flat, while statements still running built indexes,
//! and nothing on it said so. It now names what the builds in flight have
//! reserved, `building N MB in K build(s)`, and leaves that out of what it
//! calls unattributed.

use engram_graph::{BuildsInFlight, MemoryReport};
use engram_server::StatementsHeld;

const MB: usize = 1024 * 1024;

#[test]
fn the_memory_line_names_the_builds_in_flight_and_leaves_them_out_of_what_is_unattributed() {
    let report = MemoryReport {
        adjacency_tables: 416,
        adjacency_bytes: 3_699 * MB,
        adjacency_allocated_bytes: 3_699 * MB,
        memberships: 277,
        membership_bytes: 151 * MB,
        range_indexes: 266,
        range_index_bytes: 1_102 * MB,
        prop_columns: 164,
        prop_column_bytes: 322 * MB,
        ..MemoryReport::default()
    };
    let building = BuildsInFlight {
        builds: 3,
        bytes: (5_000 * MB) as u64,
        measured: 0,
        declined: 0,
    };
    let rss = 23_938 * MB;
    let line = engram_server::memory_line(&report, (8_162 * MB, 8_192 * MB), building, rss);
    assert!(
        line.contains("building 5000 MB in 3 build(s)"),
        "the memory line does not name the builds in flight: {line}"
    );
    let attributed = 8_162 + 3_699 + 151 + 1_102 + 322 + 5_000;
    assert!(
        line.ends_with(&format!("rss 23938 MB, unattributed {} MB", 23_938 - attributed)),
        "what the line calls unattributed still holds the builds in flight: {line}"
    );
}

/// THE MEMORY LINE NAMES STATEMENTS, RESULTS AND ANONYMOUS MEMORY APART FROM
/// WHAT IT CALLS UNATTRIBUTED (ledger L-2056). On a loaded server (rc.327) the line
/// called 19,907 MB of 22,000 unattributed with every structure the engine
/// held for speed let go of, and when the statements running ended memory
/// fell by 11.6 GB in three seconds: their working memory, which no figure
/// named. It names what the statements' meters hold, how many run and the
/// largest, what the results held for their clients hold, and what the
/// resident set is made of, and leaves the first two out of unattributed.
#[test]
fn the_memory_line_names_statements_results_and_anonymous_memory_apart_from_unattributed() {
    let report = MemoryReport {
        adjacency_tables: 0,
        adjacency_bytes: 0,
        adjacency_allocated_bytes: 0,
        memberships: 4,
        membership_bytes: 63 * MB,
        range_indexes: 0,
        range_index_bytes: 0,
        prop_columns: 0,
        prop_column_bytes: 0,
        ..MemoryReport::default()
    };
    let held = StatementsHeld {
        statements: (11_000 * MB) as u64,
        running: 5,
        largest: (3_400 * MB) as u64,
        results: (600 * MB) as u64,
        transactions: 0,
        open: 0,
        ..StatementsHeld::default()
    };
    let parts = engram_server::RssParts {
        anon: 21_000 * MB,
        file: 900 * MB,
        shmem: 100 * MB,
    };
    let rss = 22_000 * MB;
    let line = engram_server::memory_line_with(
        &report,
        (2_029 * MB, 8_192 * MB),
        BuildsInFlight::default(),
        held,
        (0, 0),
        (0, 0),
        rss,
        Some(parts),
    );
    assert!(
        line.contains("statements 11000 MB in 5 (largest 3400 MB), results 600 MB"),
        "the memory line does not name what statements and results hold: {line}"
    );
    assert!(
        line.contains("rss 22000 MB (anon 21000 MB, file 900 MB, shmem 100 MB)"),
        "the memory line does not say what the resident set is made of: {line}"
    );
    let attributed = 2_029 + 63 + 11_000 + 600;
    assert!(
        line.ends_with(&format!("unattributed {} MB", 22_000 - attributed)),
        "what the line calls unattributed still holds statements and results: {line}"
    );
}

/// THE MEMORY LINE NAMES WHAT THE BUILDS IN FLIGHT MEASURED, WHAT THE
/// ADJACENCY TABLES HAVE ALLOCATED AND WHAT THE OPEN TRANSACTIONS HOLD, APART
/// FROM WHAT IT CALLS UNATTRIBUTED (ledger L-2056's review; memory-pressure
/// design 2, 3a). On a loaded server a partition-wide build reserved 1,094 MB that
/// round 6 measured at 174 MB, and the adjacency tables held 3,640 MB in
/// 5,938 MB allocated: neither figure was on the line, so the run's log
/// could not say whether the in-flight build's memory or a table's spare
/// capacity made up what it called unattributed. Nor did an explicit
/// transaction's buffered writes between its statements appear on it. Each
/// is named, and kept out of unattributed at the larger of its figures.
#[test]
fn the_memory_line_names_what_builds_measured_adjacency_allocated_and_open_transactions_hold() {
    let report = MemoryReport {
        adjacency_tables: 414,
        adjacency_bytes: 3_640 * MB,
        adjacency_allocated_bytes: 5_938 * MB,
        memberships: 0,
        membership_bytes: 0,
        range_indexes: 0,
        range_index_bytes: 0,
        prop_columns: 0,
        prop_column_bytes: 0,
        ..MemoryReport::default()
    };
    let building = BuildsInFlight {
        builds: 1,
        bytes: (1_094 * MB) as u64,
        measured: (1_500 * MB) as u64,
        declined: 0,
    };
    let held = StatementsHeld {
        transactions: (2_000 * MB) as u64,
        open: 3,
        ..StatementsHeld::default()
    };
    let rss = 20_000 * MB;
    let line = engram_server::memory_line_with(&report, (2_048 * MB, 8_192 * MB), building, held, (0, 0), (0, 0), rss, None);
    assert!(
        line.contains("adjacency 3640 MB in 414 table(s) (5938 MB allocated)"),
        "the memory line does not name what the adjacency tables have allocated: {line}"
    );
    assert!(
        line.contains("building 1094 MB in 1 build(s) (measured 1500 MB)"),
        "the memory line does not name what the builds in flight measured: {line}"
    );
    assert!(
        line.contains("transactions 2000 MB in 3"),
        "the memory line does not name what the open transactions hold: {line}"
    );
    let attributed = 2_048 + 5_938 + 1_500 + 2_000;
    assert!(
        line.ends_with(&format!("rss 20000 MB, unattributed {} MB", 20_000 - attributed)),
        "what the line calls unattributed still holds the allocated adjacency, the measured build or the open \
         transactions: {line}"
    );
}

/// THE MEMORY LINE KEEPS THE INDEX COPIES IT NAMES OUT OF WHAT IT CALLS
/// UNATTRIBUTED (ledger L-2083). The index copies the store loaded from its
/// sidecars that no seek holds were named in the reclaim's clause and still
/// counted in unattributed: A loaded server's boot (build 1029) read rss 6,484 MB
/// as the cache's 483, the adjacency tables' 2,995, the memberships' 151 and
/// 2,854 unattributed, beside "index copies no seek holds 1973 MB in 492",
/// and a reader took the named copies for memory nothing accounts for. They
/// are named on the line, and unattributed is what is left.
#[test]
fn the_memory_line_keeps_the_index_copies_it_names_out_of_unattributed() {
    let report = MemoryReport {
        adjacency_tables: 366,
        adjacency_bytes: 2_995 * MB,
        adjacency_allocated_bytes: 2_995 * MB,
        memberships: 276,
        membership_bytes: 151 * MB,
        range_indexes: 0,
        range_index_bytes: 0,
        prop_columns: 0,
        prop_column_bytes: 0,
        ..MemoryReport::default()
    };
    let line = engram_server::memory_line_with(
        &report,
        (483 * MB, 8_192 * MB),
        BuildsInFlight::default(),
        StatementsHeld::default(),
        (492, (1_973 * MB) as u64),
        (0, 0),
        6_484 * MB,
        None,
    );
    assert!(
        line.contains("index copies no seek holds 1973 MB in 492; rss 6484 MB"),
        "the memory line does not name the index copies no seek holds: {line}"
    );
    assert!(
        line.ends_with(&format!("unattributed {} MB", 6_484 - 483 - 2_995 - 151 - 1_973)),
        "what the line calls unattributed still holds the index copies it names: {line}"
    );
}

/// The key filters the open paged segments hold (ledger L-2181) are pinned
/// beside their segments, outside the block cache: about 1.25 MB a young
/// segment, 125 MB across a loaded server's hundred young segments before its hourly
/// compaction. Named on the line, and kept out of what it calls unattributed,
/// as the index copies are.
#[test]
fn the_memory_line_names_the_key_filters_and_keeps_them_out_of_unattributed() {
    let report = MemoryReport {
        adjacency_tables: 1,
        adjacency_bytes: 100 * MB,
        adjacency_allocated_bytes: 100 * MB,
        memberships: 1,
        membership_bytes: 10 * MB,
        range_indexes: 0,
        range_index_bytes: 0,
        prop_columns: 0,
        prop_column_bytes: 0,
        ..MemoryReport::default()
    };
    let line = engram_server::memory_line_with(
        &report,
        (500 * MB, 4_096 * MB),
        BuildsInFlight::default(),
        StatementsHeld::default(),
        (0, 0),
        (104, (130 * MB) as u64),
        2_000 * MB,
        None,
    );
    assert!(
        line.contains("key filters 130 MB in 104 segment(s); rss 2000 MB"),
        "the memory line does not name the key filters: {line}"
    );
    assert!(
        line.ends_with(&format!("unattributed {} MB", 2_000 - 500 - 100 - 10 - 130)),
        "what the line calls unattributed still holds the key filters it names: {line}"
    );
}

/// THE MEMORY LINE NAMES THE VECTOR INDEXES, THE TEXT INDEXES, THE DEGREE
/// TABLES AND THE CHANGE LOGS THE GRAPHS HOLD, AND LEAVES THEM OUT OF WHAT IT
/// CALLS UNATTRIBUTED (ledger L-2281). On a loaded server the line called 10 to 18
/// GB of a resident set of 27 to 39 unattributed, with twenty vector indexes
/// and thirteen fulltext indexes warm and degree tables built by its
/// statements, and no line counted any of them. A report that holds none
/// names none, and its line is as it was.
#[test]
fn the_memory_line_names_what_the_graphs_hold_beside_their_derived_structures() {
    let report = MemoryReport {
        adjacency_tables: 415,
        adjacency_bytes: 4_484 * MB,
        adjacency_allocated_bytes: 5_758 * MB,
        memberships: 279,
        membership_bytes: 247 * MB,
        range_indexes: 613,
        range_index_bytes: 2_530 * MB,
        prop_columns: 283,
        prop_column_bytes: 299 * MB,
        rel_prop_bytes: 0,
        prop_column_value_bytes: 0,
        prop_column_aligned_bytes: 0,
        prop_columns_unserved: 0,
        prop_column_unserved_bytes: 0,
        vector_indexes: 20,
        vector_index_bytes: 1_800 * MB,
        text_indexes: 13,
        text_index_bytes: 2_200 * MB,
        degree_tables: 9,
        degree_table_bytes: 640 * MB,
        change_log_entries: 1_500_000,
        change_log_bytes: 96 * MB,
        adjacency_snapshots: 4_100,
        adjacency_snapshot_bytes: 210 * MB,
        rel_populations: 3,
        rel_population_bytes: 420 * MB,
        path_trees: 200,
        path_tree_bytes: 130 * MB,
        known_ends: 12,
        known_end_bytes: 5 * MB,
        algo_results: 7,
        algo_result_bytes: 60 * MB,
        kept_projections: 5,
        kept_projection_bytes: 700 * MB,
        embedding_models: 1,
        embedding_model_bytes: 106 * MB,
        cached_statements: 3_000,
        cached_statement_bytes: 170 * MB,
        kept_identities: 800_000,
        kept_identity_bytes: 80 * MB,
    };
    let rss = 27_191 * MB;
    let line = engram_server::memory_line(&report, (5_143 * MB, 16_384 * MB), BuildsInFlight::default(), rss);
    assert!(
        line.contains(
            "transactions 0 MB in 0, vector indexes 1800 MB in 20, text indexes 2200 MB in 13, degree tables 640 MB in 9, \
             adjacency snapshots 210 MB in 4100, relationship populations 420 MB in 3, shortest-path trees 130 MB in 200, \
             known hop ends 5 MB in 12, algorithm results 60 MB in 7, algorithm projections 700 MB in 5, built-in embedder 106 MB in 1, \
             statement caches 170 MB in 3000, \
             identities kept 80 MB in 800000, change logs 96 MB; \
             rss 27191 MB"
        ),
        "the memory line does not name what the graphs hold beside their derived structures: {line}"
    );
    let attributed = 5_143 + 5_758 + 247 + 2_530 + 299 + 1_800 + 2_200 + 640 + 96 + 210 + 420 + 130 + 5 + 60 + 700 + 106 + 170 + 80;
    assert!(
        line.ends_with(&format!("rss 27191 MB, unattributed {} MB", 27_191 - attributed)),
        "what the line calls unattributed still holds what it names: {line}"
    );

    // One of the four alone is named alone.
    let tables_alone = MemoryReport {
        degree_tables: 2,
        degree_table_bytes: 80 * MB,
        ..MemoryReport::default()
    };
    let line = engram_server::memory_line(&tables_alone, (0, 0), BuildsInFlight::default(), 200 * MB);
    assert!(line.contains("transactions 0 MB in 0, degree tables 80 MB in 2; rss 200 MB"), "{line}");
    assert!(line.ends_with("unattributed 120 MB"), "{line}");

    // None held: the line names none.
    let line = engram_server::memory_line(&MemoryReport::default(), (0, 0), BuildsInFlight::default(), 200 * MB);
    for what in [
        "vector indexes",
        "text indexes",
        "degree tables",
        "adjacency snapshots",
        "relationship populations",
        "shortest-path trees",
        "known hop ends",
        "algorithm results",
        "algorithm projections",
        "built-in embedder",
        "statement caches",
        "identities kept",
        "change logs",
    ] {
        assert!(!line.contains(what), "a report that holds no {what} names them: {line}");
    }
    assert!(line.contains("transactions 0 MB in 0; rss 200 MB, unattributed 200 MB"), "{line}");
}

/// THE OPEN SEGMENTS' SPARSE INDEXES ARE NAMED AND KEPT OUT OF UNATTRIBUTED
/// (ledger L-2281): a handle and a first key for every block of every open
/// paged segment, resident outside the block cache. Under a megabyte the
/// line says nothing of them, as a pair of the filters alone says nothing.
#[test]
fn the_memory_line_names_the_open_segments_sparse_indexes() {
    const MB: usize = 1024 * 1024;
    let report = engram_graph::MemoryReport::default();
    let building = engram_graph::BuildsInFlight::default();
    let held = engram_server::StatementsHeld::default();
    let line = |anchors: engram_server::SegmentAnchors| {
        engram_server::memory_line_with(&report, (1_024 * MB, 4_096 * MB), building, held, (0, 0), anchors, 3_000 * MB, None)
    };
    let with = line(engram_server::SegmentAnchors {
        filtered: 3,
        filter_bytes: 40 * MB as u64,
        index_bytes: 600 * MB as u64,
        ..engram_server::SegmentAnchors::default()
    });
    assert!(with.contains(", key filters 40 MB in 3 segment(s), segment indexes 600 MB"), "{with}");
    // 3,000 less the cache's 1,024, the filters' 40 and the indexes' 600.
    assert!(with.ends_with("rss 3000 MB, unattributed 1336 MB"), "{with}");
    let small = line(engram_server::SegmentAnchors {
        filtered: 3,
        filter_bytes: 40 * MB as u64,
        index_bytes: MB as u64 - 1,
        ..engram_server::SegmentAnchors::default()
    });
    assert!(!small.contains("segment indexes"), "{small}");
    let pair = engram_server::memory_line_with(&report, (1_024 * MB, 4_096 * MB), building, held, (0, 0), (3u64, 40 * MB as u64), 3_000 * MB, None);
    assert!(!pair.contains("segment indexes"), "{pair}");
    assert!(pair.ends_with("rss 3000 MB, unattributed 1936 MB"), "{pair}");
}

/// The sealed segments still resident and the commit log's entries in
/// memory are named, and kept out of what the line calls unattributed (unit
/// B): each holds a copy of the records written since the last spill and
/// release, and the line called both unattributed.
#[test]
fn the_memory_line_names_resident_segments_and_the_logs_entries() {
    const MB: usize = 1024 * 1024;
    let report = engram_graph::MemoryReport::default();
    let building = engram_graph::BuildsInFlight::default();
    let held = engram_server::StatementsHeld::default();
    let anchors = engram_server::SegmentAnchors {
        resident_segments: 2,
        resident_bytes: 700 * MB as u64,
        log_entries: 90_000,
        log_bytes: 300 * MB as u64,
        ..engram_server::SegmentAnchors::default()
    };
    let line = engram_server::memory_line_with(&report, (1_024 * MB, 4_096 * MB), building, held, (0, 0), anchors, 3_000 * MB, None);
    assert!(line.contains(", resident segments 700 MB in 2, log entries 300 MB in 90000"), "{line}");
    // 3,000 less the cache's 1,024, the segments' 700 and the log's 300.
    assert!(line.ends_with("rss 3000 MB, unattributed 976 MB"), "{line}");
    let none = engram_server::memory_line_with(&report, (1_024 * MB, 4_096 * MB), building, held, (0, 0), (0u64, 0u64), 3_000 * MB, None);
    assert!(!none.contains("resident segments") && !none.contains("log entries"), "{none}");
}

/// What statements still hold of what a cache let go of meanwhile is named,
/// and kept out of what the line calls unattributed (unit B).
#[test]
fn the_memory_line_names_what_statements_hold_after_its_let_go() {
    const MB: usize = 1024 * 1024;
    let report = engram_graph::MemoryReport::default();
    let building = engram_graph::BuildsInFlight::default();
    let held = engram_server::StatementsHeld {
        let_go: 450 * MB as u64,
        let_go_held: 3,
        ..engram_server::StatementsHeld::default()
    };
    let line = engram_server::memory_line_with(&report, (1_024 * MB, 4_096 * MB), building, held, (0, 0), (0u64, 0u64), 3_000 * MB, None);
    assert!(line.contains(", held by statements after their let-go 450 MB in 3"), "{line}");
    // 3,000 less the cache's 1,024 and the 450 statements hold.
    assert!(line.ends_with("rss 3000 MB, unattributed 1526 MB"), "{line}");
}
