//! A full-text question, answered: by its term index, by a scan where the
//! index cannot serve, and by a scan that sums term frequencies for an index
//! declared before there was any other scoring.
//!
//! What each holds for the question's words, and for the hits it keeps, is
//! on its statement's meter as it grows, and each hears its statement's stop
//! at least every [`Pace::STEPS`] words or postings and at every document it
//! reads. Neo4j's own procedure and the SEARCH clause take
//! [`MOST_WORDS`] different words, as Lucene does; engram's own two
//! procedures take a passage of any length, bounded by the meter and the stop.

use std::collections::BTreeSet;

use engram_cypher::Value;
use engram_observe::counted;
use engram_store::fulltext::analyzers::{Analyzer, ReadBy, Step};
use engram_store::fulltext::query::has_signs;
use engram_store::term::{Corpus, Pace, QueryPlan, Question};

use crate::interp::RunError;
use crate::stmt_memory::{Charge, graph_err, value_bytes};
use crate::{Graph, GraphError};

/// The most different words a question may hold where Neo4j's limit stands:
/// Lucene's most clauses in one query.
pub(crate) const MOST_WORDS: usize = 1024;

/// What a different word takes while they are counted, beside its bytes.
const COUNTED_WORD_BYTES: u64 = 64;

/// What a search tells as it goes, heard by its statement: a stop ends it,
/// and the bytes it holds are `charge`'s.
pub(crate) fn heard(charge: &mut Charge) -> impl FnMut(u64) -> Result<(), GraphError> {
    move |bytes| {
        crate::cancel::check().map_err(graph_err)?;
        charge.set(bytes).map_err(graph_err)
    }
}

/// Refuse `query`, by name, where it holds more than [`MOST_WORDS`]
/// different words as `by` reads it; `asked` is what was asked, as its caller
/// writes it. A word repeated counts once. One with a sign of the query
/// language is counted as it is read ([`crate::fulltext_asked`]): its AND is
/// no word.
pub(crate) fn within_word_limit(query: &str, by: Analyzer, asked: &str) -> Result<(), RunError> {
    if has_signs(query) { Ok(()) } else { hold_to_the_word_limit(query, by, asked) }
}

/// The refusal of a question of more different words than [`MOST_WORDS`].
pub(crate) fn too_many_words(asked: &str) -> RunError {
    RunError::Semantic(format!(
        "{asked} takes a full-text query of at most {MOST_WORDS} different words, and this one has more"
    ))
}

/// [`within_word_limit`] of a question read as plain words.
pub(crate) fn hold_to_the_word_limit(query: &str, by: Analyzer, asked: &str) -> Result<(), RunError> {
    let most = by.steps_of_words(query).filter(|s| matches!(s, Step::Word(_))).take(MOST_WORDS + 1).count();
    if most <= MOST_WORDS {
        return Ok(());
    }
    let mut charge = Charge::new();
    let mut hears = heard(&mut charge);
    let mut pace = Pace::new(&mut hears);
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for step in by.steps_of_words(query) {
        pace.steps(1)?;
        let Step::Word(word) = step else {
            continue;
        };
        let bytes = COUNTED_WORD_BYTES + word.len() as u64;
        if seen.insert(word) {
            pace.holds(bytes)?;
        }
        if seen.len() > MOST_WORDS {
            return Err(too_many_words(asked));
        }
    }
    Ok(())
}

/// One document gathered by the fallback scan: the node, each question word
/// its fields have, by field, with how often, its fields' lengths, and its id
/// for the tie-break.
type ScannedDoc = (Value, Vec<Vec<(usize, u32)>>, Vec<u32>, u64);

/// The documents a scan answers over.
pub(crate) struct Documents<'a> {
    /// The ids under one of the index's names, as the statement sees them.
    pub(crate) listed: &'a dyn Fn(&str) -> Result<Vec<u64>, GraphError>,
    /// The document of an id, as the statement sees it: `None` where it is
    /// none of the index's.
    pub(crate) read: &'a dyn Fn(u64) -> Result<Option<Value>, GraphError>,
    /// Whether one without a word in any property of the index's counts
    /// among its documents.
    pub(crate) wordless: bool,
    /// The analyzers they and the question are read by.
    pub(crate) by: ReadBy,
}

/// The hits of `query`, read by `analyzer`, in `idx`, best first: `reach` of
/// them at most, and `read` asked for each alone.
pub(crate) fn bm25_hits(
    idx: &engram_store::term::TermIndex,
    analyzer: Analyzer,
    query: &str,
    reach: Option<usize>,
    read: &dyn Fn(u64) -> Result<Option<Value>, GraphError>,
) -> Result<Vec<(Value, f64)>, GraphError> {
    // What the search holds, its hits among it, until their documents are
    // built.
    let mut searching = Charge::new();
    let hits = {
        let mut hears = heard(&mut searching);
        idx.query_by(analyzer, query, reach, &mut Pace::new(&mut hears))?
    };
    let mut out = Vec::new();
    // Each hit it builds a document for, charged to its statement's meter
    // (ledger L-2056's review).
    let mut held = Charge::new();
    for hit in hits {
        crate::cancel::check().map_err(graph_err)?;
        let Ok(b) = <[u8; 8]>::try_from(&hit.body[..]) else {
            continue;
        };
        if let Some(document) = read(u64::from_be_bytes(b))? {
            out.push((document, hit.score));
            held.rows(out.len(), || out.last().map_or(0, |(d, _)| value_bytes(d) + 8)).map_err(graph_err)?;
        }
    }
    counted!("graph.fulltext queries");
    Ok(out)
}

impl Graph {
    /// Answer a fulltext query from the term index, or `None` to scan.
    ///
    /// `reach` bounds how many of the best hits are wanted (a query's `skip +
    /// limit`): only those are kept, and only those are materialised as
    /// nodes, which is where an unbounded query spent its time.
    pub(crate) fn fulltext_bm25(
        &self,
        name: &str,
        labels: &[String],
        props: &[String],
        by: ReadBy,
        query: &str,
        reach: Option<usize>,
    ) -> Result<Option<Vec<(Value, f64)>>, GraphError> {
        let Some(idx) = self.ensure_term_index(name, labels, props, by.documents) else {
            // STOPPED WAITING ON THE INDEX'S BUILD, OR BUILDING IT (ledger
            // L-2664): answered as stopped, by its stop's name, and never by
            // the scan, which would read every document for an answer its
            // stop has already taken.
            if crate::cancel::cancel_requested() {
                return Err(GraphError::Cancelled);
            }
            return Ok(None);
        };
        // What the statement's own copy holds, until its hits are built.
        let mut copy = Charge::new();
        let Some(idx) = self.term_index_with_own_writes(idx, labels, props, &mut copy)? else {
            return Ok(None);
        };
        bm25_hits(&idx, by.question, query, reach, &|id| self.node(id)).map(Some)
    }

    /// The BM25 answer over the nodes of `labels`, computed the slow way
    /// ([`Graph::bm25_by_scan`]).
    pub(crate) fn fulltext_bm25_by_scan(
        &self,
        labels: &[String],
        props: &[String],
        by: ReadBy,
        query: &str,
    ) -> Result<Vec<(Value, f64)>, GraphError> {
        let nodes = Documents {
            listed: &|label| self.nodes_by_label(Some(label)),
            read: &|id| self.node(id),
            wordless: true,
            by,
        };
        Graph::bm25_by_scan(labels, props, query, &nodes)
    }

    /// The BM25 answer computed the slow way, by a scan of `documents` under
    /// `names`.
    ///
    /// **THE SAME SCORER, NOT AN APPROXIMATION OF IT.** This gathers the same
    /// corpus statistics and calls the same summation, so a differential test
    /// can compare the two arms bit for bit. A second scoring implementation
    /// here would be a second set of rounding decisions, and the test
    /// comparing them would have to loosen until it stopped catching anything.
    pub(crate) fn bm25_by_scan(
        names: &[String],
        props: &[String],
        query: &str,
        documents: &Documents<'_>,
    ) -> Result<Vec<(Value, f64)>, GraphError> {
        let mut asking = Charge::new();
        let mut hears = heard(&mut asking);
        let mut pace = Pace::new(&mut hears);
        let question = Question::of(query, documents.by.question, &mut pace)?;
        if question.is_empty() {
            return Ok(Vec::new());
        }
        let nf = props.len();
        let nw = question.words().len();

        let mut seen = BTreeSet::new();
        let mut docs: Vec<ScannedDoc> = Vec::new();
        let mut held = Charge::new();
        let mut corpus = Corpus {
            docs: 0,
            with_field: vec![0; nf],
            sum_len: vec![0; nf],
        };
        // How many documents have each word, by field and then by word.
        pace.holds(8 * nf.saturating_mul(nw) as u64)?;
        let mut df = vec![0u64; nf * nw];

        for name in names {
            for id in (documents.listed)(name)? {
                crate::cancel::check().map_err(graph_err)?;
                if !seen.insert(id) {
                    continue;
                }
                let Some(node) = (documents.read)(id)? else { continue };
                let (Value::Node { props: nprops, .. } | Value::Rel { props: nprops, .. }) = &node else {
                    continue;
                };
                let mut found: Vec<Vec<(usize, u32)>> = vec![Vec::new(); nf];
                let mut dl = vec![0u32; nf];
                for (f, p) in props.iter().enumerate() {
                    let Some(Value::Str(text)) = nprops.get(p) else {
                        continue;
                    };
                    let (freqs, len) = documents.by.documents.term_freqs(text);
                    if len == 0 {
                        continue;
                    }
                    dl[f] = len;
                    corpus.with_field[f] += 1;
                    corpus.sum_len[f] += u64::from(len);
                    for (term, tf) in &freqs {
                        if let Some(word) = question.find(term) {
                            found[f].push((word, *tf));
                            df[f * nw + word] += 1;
                        }
                    }
                    // By the words' numbers, the order the sum takes them in.
                    found[f].sort_unstable();
                }
                if !documents.wordless && dl.iter().all(|len| *len == 0) {
                    continue;
                }
                corpus.docs += 1;
                docs.push((node, found, dl, id));
                // Every document of the labels, held until each is scored:
                // charged to the statement's meter (ledger L-2056's review).
                held.rows(docs.len(), || {
                    docs.last().map_or(0, |(n, found, dl, _)| {
                        let words = found.iter().map(|w| w.capacity() * std::mem::size_of::<(usize, u32)>() + 24);
                        value_bytes(n) + (words.sum::<usize>() + dl.len() * 4 + 56) as u64
                    })
                })
                .map_err(graph_err)?;
            }
        }

        let mut plan = QueryPlan::new(nf, question, &corpus, &mut pace)?;
        for f in 0..nf {
            for word in 0..nw {
                pace.steps(1)?;
                plan.weigh(f, word, df[f * nw + word]);
            }
        }

        let mut scored: Vec<(u64, Value, f64)> = Vec::new();
        let mut order = Vec::new();
        for (node, found, dl, id) in docs {
            pace.steps(1 + plan.repeats())?;
            let score = plan.score(&found, &dl, &mut order);
            if score > 0.0 {
                scored.push((id, node, score));
            }
        }
        // The SAME total order the index arm uses: score descending, then id.
        scored.sort_by(|a, b| b.2.total_cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
        counted!("graph.fulltext queries");
        Ok(scored.into_iter().map(|(_, n, s)| (n, s)).collect())
    }

    /// The answer of an index scored by term frequency: a scan of its labels,
    /// each document's score the number of its words the question has, a word
    /// counted as often as the question repeats it.
    pub(crate) fn fulltext_by_frequency(
        &self,
        labels: &[String],
        props: &[String],
        by: ReadBy,
        query: &str,
    ) -> Result<Vec<(Value, f64)>, GraphError> {
        let mut asking = Charge::new();
        let mut hears = heard(&mut asking);
        let mut pace = Pace::new(&mut hears);
        let question = Question::of(query, by.question, &mut pace)?;
        if question.is_empty() {
            return Ok(Vec::new());
        }
        let mut scored: Vec<(Value, f64)> = Vec::new();
        // Each document it scores, charged to its statement's meter (ledger
        // L-2056's review): a scan of a label holds every matching node.
        let mut held = Charge::new();
        let mut seen = BTreeSet::new();
        for label in labels {
            for id in self.nodes_by_label(Some(label))? {
                crate::cancel::check().map_err(graph_err)?;
                if !seen.insert(id) {
                    continue;
                }
                let Some(node) = self.node(id)? else { continue };
                let Value::Node { props: nprops, .. } = &node else {
                    continue;
                };
                let mut score = 0u64;
                for p in props {
                    if let Some(Value::Str(text)) = nprops.get(p) {
                        for step in by.documents.steps(text) {
                            pace.steps(1)?;
                            let Step::Word(word) = step else {
                                continue;
                            };
                            if let Some(word) = question.find(&word) {
                                score += question.times(word) as u64;
                            }
                        }
                    }
                }
                if score > 0 {
                    scored.push((node, score as f64));
                    held.rows(scored.len(), || scored.last().map_or(0, |(n, _)| value_bytes(n) + 8)).map_err(graph_err)?;
                }
            }
        }
        scored.sort_by(|a, b| b.1.total_cmp(&a.1));
        counted!("graph.fulltext queries");
        Ok(scored)
    }
}
