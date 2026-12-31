//! The property-column budget a server takes where none is set is a sixteenth
//! of the memory it may use, and at most the engine's own (ledger L-2736): the
//! relationship values kept take as much again, and both stand beside a block
//! cache sized from the same memory.

use engram_graph::PROP_COLUMN_BUDGET_BYTES;
use engram_server::derive_prop_column_bytes;

const GIB: u64 = 1 << 30;

#[test]
fn a_small_container_gives_its_columns_a_sixteenth() {
    for gib in [1, 2, 4, 8, 12] {
        assert_eq!(derive_prop_column_bytes(gib * GIB) as u64, gib * GIB / 16, "the columns of a container of {gib} GiB");
    }
}

#[test]
fn a_container_of_sixteen_gibibytes_and_more_gives_the_engines_own() {
    for gib in [16, 24, 160] {
        assert_eq!(derive_prop_column_bytes(gib * GIB), PROP_COLUMN_BUDGET_BYTES, "{gib} GiB");
    }
}
