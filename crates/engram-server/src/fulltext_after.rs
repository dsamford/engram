//! The fulltext indexes a start builds once it serves (ledger L-2664).
//!
//! A start's warm built every declared fulltext index before the server
//! answered: one after another on the boot's thread, each member's record
//! read whole and its text tokenised. The warm leaves them now
//! (`Graph::set_fulltext_after_listening`), and the working set's thread
//! builds them first once the server serves, then its columns: the two never
//! run at once. A query of an index not built yet waits for the build in
//! flight, its own stop bounding the wait, or builds it, as before any warm;
//! never two builds of one index at once, never an answer from part of one.

use engram_graph::Graph;

/// Build the fulltext indexes `graph`'s warm left for after listening
/// ([`Graph::warm_fulltext_after_listening`]), on the calling thread, under
/// the server's stop, and say in one line how many were built, how many
/// were not and why, the blocks they read and the time since the thread
/// found the server serving. Nothing where the warm left none.
pub(crate) fn build_owed(ctl: &crate::control::Control, graph: &Graph) {
    if !graph.fulltext_after_listening() {
        return;
    }
    let began = crate::mono_ms();
    // Its own block reads, counted on this thread, where every one of its
    // builds reads: the statements beside it read on theirs.
    let (done, counters) = engram_observe::with_counters(|| {
        engram_graph::with_cancel(Some(ctl.stop_flag()), || graph.warm_fulltext_after_listening())
    });
    engram_observe::log_line!(
        "[engram-server] fulltext indexes after listening: {done}; {} block(s) read, in {} ms since the server \
         began serving",
        counters.get("paged.pread").copied().unwrap_or(0),
        crate::mono_ms().saturating_sub(began)
    );
}
