//! How far a start is, said every ten seconds while its warm runs: the port is
//! not open until it ends, and nobody can ask.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::{Acquire, Release};
use std::time::{Duration, Instant};

use engram_graph::Graph;

use crate::control::Control;

/// How long between two lines, and before the first.
const EVERY: Duration = Duration::from_secs(10);

/// How soon its thread sees that the warm ended.
const LOOKS: Duration = Duration::from_millis(100);

/// A warm that is told of, until this is let go of.
pub(crate) struct Telling(Arc<AtomicBool>);

impl Telling {
    /// Tell of `graph`'s warm, which begins now, on a thread of its own.
    pub(crate) fn begin(ctl: &Arc<Control>, graph: &Arc<Graph>) -> Telling {
        let ended = Arc::new(AtomicBool::new(false));
        let (told, stop, graph) = (Arc::clone(&ended), Arc::clone(ctl), Arc::clone(graph));
        ctl.must_spawn("warm-progress", None, move || {
            let began = Instant::now();
            let mut next = EVERY;
            while !told.load(Acquire) && !stop.wait(LOOKS) {
                if began.elapsed() < next {
                    continue;
                }
                next += EVERY;
                if let Some(line) = line(began.elapsed(), graph.warm_progress()) {
                    engram_observe::log_line!("{line}");
                }
            }
        });
        Telling(ended)
    }
}

impl Drop for Telling {
    fn drop(&mut self) {
        self.0.store(true, Release);
    }
}

fn line(since: Duration, progress: Option<String>) -> Option<String> {
    progress.map(|p| format!("[engram-server] warming for {} s, not answering yet: {p}", since.as_secs()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_says_how_long_and_how_far() {
        let of = |p: Option<&str>| line(Duration::from_secs(20), p.map(str::to_string));
        assert_eq!(
            of(Some("building range indexes: 120 of 373")).as_deref(),
            Some("[engram-server] warming for 20 s, not answering yet: building range indexes: 120 of 373")
        );
        assert_eq!(of(None), None, "a graph that warms nothing is told of");
    }
}
