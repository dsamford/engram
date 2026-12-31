//! A BM25 term index — the one that stops full-text search being a scan.
//!
//! # What it replaces
//!
//! `db.index.fulltext.queryNodes` walked every node of every covered label and
//! re-tokenised its text ON EVERY QUERY, scoring by raw summed term frequency.
//! That is O(label × properties × text) per statement, and the scoring has no
//! IDF and no length normalisation — so a term appearing in every document
//! counts as much as one appearing in three, and a long document outranks a
//! short one merely for being long.
//!
//! # Scored per FIELD, not per document
//!
//! Postings are keyed `(field, term)` and lengths are kept per field. That is
//! what makes the write hook cheap: `SET n.title = …` replaces field `title`'s
//! postings and its length and nothing else, and the new title is already in
//! the property change log — for a string property the logged value IS the
//! text — so a catch-up performs **no record reads at all**.
//!
//! A document-level BM25 over the concatenated properties would make `dl` a
//! function of every field, so a write to any one property would force a whole
//! record re-read and re-tokenise. That is the write-hook cost problem, and
//! decomposing by field dissolves it rather than mitigating it. It is also what
//! Lucene does for a multi-field query, so it is closer to the incumbent rather
//! than further from it.
//!
//! # A non-string field is zero terms, not a poisoned index
//!
//! This is the one place the discipline diverges from
//! [`crate::trigram::TrigramIndex`], deliberately. That index is a CANDIDATE
//! GENERATOR: the caller only ever re-verifies what it was handed, so a row it
//! silently omitted is a row lost, and any unindexable value therefore disables
//! it. This index is an ANSWER PRODUCER that must agree with the fallback scan
//! — and the scan's own rule is `if let Some(Value::Str(text))`, which ignores
//! a non-string property. Agreeing with the definition is not a floor, so a
//! non-string field contributes nothing, is counted, and changes nothing else.

use std::cmp::{Ordering, Reverse};
use std::collections::binary_heap::PeekMut;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::sync::Arc;

use engram_key::KeyPrefix;
use engram_key::value::Tag;
use engram_observe::{counted, sometimes};

use crate::Store;
use crate::fulltext::analyzers::Analyzer;
use crate::record::{PropertyId, get_property};

mod asked;
mod question;
pub use asked::{Asking, Facts, Texts, Unanswered, Weights};
pub use question::{Pace, QueryPlan, Question};

/// A document's store key, SHARED between all of its term entries.
///
/// The same change, for the same reason, as `crate::trigram::BodyKey`: a
/// document contributes one entry per distinct TERM, all naming one key, so
/// the owned form stored a copy per term and the fold — which rebuilds the
/// base by cloning every surviving entry — paid a heap allocation for each.
/// `Arc<[u8]>` orders and compares by content, so nothing about the index's
/// behaviour changes.
type BodyKey = Arc<[u8]>;

/// How many overlay entries accumulate before the overlay is folded into a new
/// base.
///
/// # A constant, and not a fraction of the base
///
/// This index has the same shape as the trigram one — a document contributes
/// one overlay entry per distinct TERM, not one per write — so it invites the
/// same criticism of the constant, and the same answer applies. Folding at a
/// fraction of the base was tried there, measured, and reverted: a catch-up
/// deep-copies the overlay on every stale read, so a larger threshold charges
/// every reader to spare a rare fold, and a threshold large enough to hide the
/// fold only postpones it. See `crate::trigram::FOLD_AT` for the table.
///
/// Not re-measured here, and that is the honest status: the argument carries
/// over, the numbers do not. The fold spike is a real defect in both indexes,
/// and the fix for it is structural — fold off the reader's thread, or make
/// the overlay copy cheap — not a different number here.
const FOLD_AT: usize = 4_096;

/// How many removals are kept in the small sorted bucket before merging.
const RECENT_CAP: usize = 256;

/// Lucene's BM25 saturation parameter.
///
/// **NOT TUNABLE.** A knob nobody has measured is a lever without a
/// measurement, and a per-index float would have to round-trip through the
/// catalogue's JSON exactly or two builds would score the same corpus
/// differently. The rejected alternative is `OPTIONS { k1: …, b: … }`.
pub const K1: f64 = 1.2;

/// Lucene's BM25 length-normalisation parameter. See [`K1`].
pub const B: f64 = 0.75;

/// A field's position in the index's declared property list.
///
/// Declaration order is part of the index's identity — `ON EACH [n.title,
/// n.body]` and `ON EACH [n.body, n.title]` are different indexes — and it is
/// also the order every score is accumulated in, which is what makes the
/// summation reproducible.
pub type FieldId = u16;

/// One `(field, term)` posting key.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FieldTerm {
    /// Which declared property.
    pub field: FieldId,
    /// The analysed term.
    pub term: String,
}

/// One document's per-field token counts.
///
/// A zero length means the field is absent, empty, or not a string — three
/// states the fallback scan also cannot tell apart, which is the point.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DocLen {
    body: Vec<u8>,
    len: Vec<u32>,
}

/// Corpus totals, per field.
///
/// Every member is a sum or a count, never an approximation, which is what
/// lets a catch-up keep them EXACTLY equal to a rebuild's.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Corpus {
    /// Documents in the population.
    pub docs: u64,
    /// Per field: documents whose value analysed to at least one token.
    pub with_field: Vec<u64>,
    /// Per field: the sum of `dl` over those documents.
    pub sum_len: Vec<u64>,
}

impl Corpus {
    /// The mean length of field `f`, over the documents that carry it.
    ///
    /// Zero when nothing carries it — which makes the length factor degenerate
    /// rather than divide by zero, and is handled at the one site that reads
    /// it.
    #[must_use]
    pub fn avgdl(&self, f: FieldId) -> f64 {
        let i = f as usize;
        let n = self.with_field.get(i).copied().unwrap_or(0);
        if n == 0 {
            return 0.0;
        }
        self.sum_len.get(i).copied().unwrap_or(0) as f64 / n as f64
    }
}

/// One posting: its field and term, its document, and how often the
/// document's field has the term.
type Entry = (FieldTerm, BodyKey, u32);

/// The entries of `term` in `field`, `entries` being sorted.
fn run_of<'a>(entries: &'a [Entry], field: FieldId, term: &str) -> &'a [Entry] {
    let lo = entries.partition_point(|(key, _, _)| (key.field, key.term.as_str()) < (field, term));
    let entries = &entries[lo..];
    let hi = entries.partition_point(|(key, _, _)| (key.field, key.term.as_str()) <= (field, term));
    &entries[..hi]
}

/// The live postings of one word in one field, walked document by document,
/// ascending and each document once.
#[derive(Clone)]
struct Postings<'a> {
    index: &'a TermIndex,
    base: &'a [Entry],
    added: &'a [Entry],
    field: usize,
    /// The word's number in its question.
    word: usize,
    /// How often the field of the document it stands at has the word.
    tf: u32,
}

impl<'a> Postings<'a> {
    /// The next document, or `None` past the last. The entries passed are
    /// added to `walked`.
    fn advance(&mut self, walked: &mut usize) -> Option<&'a [u8]> {
        while let Some((_, body, _)) = self.base.first() {
            if !self.index.base_is_stale(body) {
                break;
            }
            self.base = &self.base[1..];
            *walked += 1;
        }
        let entry: &'a Entry = match (self.base.first(), self.added.first()) {
            (Some(b), Some(a)) => {
                if a.1 < b.1 {
                    a
                } else {
                    b
                }
            }
            (Some(e), None) | (None, Some(e)) => e,
            (None, None) => return None,
        };
        let body: &'a [u8] = &entry.1;
        for run in [&mut self.base, &mut self.added] {
            while run.first().is_some_and(|e| &e.1[..] == body) {
                *run = &run[1..];
                *walked += 1;
            }
        }
        self.tf = entry.2;
        Some(body)
    }
}

/// A hit being ranked, ordered best first: the higher score, and between
/// equal scores the lesser body.
struct Ranked<'a> {
    score: f64,
    body: &'a [u8],
}

impl Ord for Ranked<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        other.score.total_cmp(&self.score).then_with(|| self.body.cmp(other.body))
    }
}

impl PartialOrd for Ranked<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Ranked<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Ranked<'_> {}

/// What a search holds for a word a field has: its postings' place, in a list
/// that doubles as it grows, its document's in the order they are walked in,
/// and its place among a document's words.
const LIST_BYTES: u64 = (2 * std::mem::size_of::<Postings<'static>>()
    + std::mem::size_of::<Reverse<(&'static [u8], usize)>>()
    + 2 * std::mem::size_of::<(usize, u32)>()) as u64;

/// What a search holds for a hit it keeps, beside its body's bytes: its place
/// among the best, in a list that doubles as it grows, and the hit handed
/// over, with its body's allocation.
const HIT_BYTES: u64 = (2 * std::mem::size_of::<Ranked<'static>>() + std::mem::size_of::<Hit>() + 16) as u64;

/// The derived term index.
#[derive(Debug, Clone)]
pub struct TermIndex {
    fields: Arc<Vec<PropertyId>>,
    /// By which every document it holds was read, and every one it takes in is.
    analyzer: Analyzer,
    /// Sorted `(key, body, tf)` — the immutable BASE, shared behind an `Arc` so
    /// carrying the index over a write shares it rather than copying it.
    entries: Arc<Vec<(FieldTerm, BodyKey, u32)>>,
    /// Entries written since the base was last folded. Bounded by [`FOLD_AT`].
    added: Vec<(FieldTerm, BodyKey, u32)>,
    /// Bodies whose BASE entries no longer apply.
    ///
    /// **APPLIES TO THE BASE ONLY, NEVER TO THE OVERLAY.** A document being
    /// re-indexed is marked here so its old entries stop being returned while
    /// its new ones sit in `added`; filtering `added` as well would subtract
    /// away the very entries a catch-up just wrote and leave the document
    /// findable by nothing. That was a real bug in the trigram index, caught by
    /// its equals-a-rebuild test, and it is repeated here because the rule is
    /// not obvious from either structure alone.
    removed: Arc<BTreeSet<Vec<u8>>>,
    /// Removals not yet merged into `removed`, kept sorted and small.
    removed_recent: Vec<Vec<u8>>,
    /// Per-document field lengths, body-ascending.
    docs: Arc<Vec<DocLen>>,
    corpus: Corpus,
    as_of: u64,
    /// Fields that carried a value which was not a string. Counted, never
    /// fatal — see the module documentation.
    non_string_fields: u64,
}

/// What changed about one document.
#[derive(Clone, Debug, Default)]
pub struct DocChange {
    /// Per-field replacements. `None` means the field now analyses to nothing.
    pub fields: Vec<(FieldId, Option<FieldContent>)>,
    /// `fields` is the document's COMPLETE content rather than a patch — a node
    /// that JOINED the population. Without this, a joining document with an
    /// empty title would keep whatever the index last held for that field.
    pub whole: bool,
    /// The document left the population. Overrides everything else.
    pub gone: bool,
}

/// One field's analysed content.
#[derive(Clone, Debug)]
pub struct FieldContent {
    /// Distinct terms with their counts, ascending.
    pub freqs: Vec<(String, u32)>,
    /// The field's length in tokens, with multiplicity — BM25's `dl`.
    pub len: u32,
}

impl FieldContent {
    /// Analyse `text` into content, by the analyzer an index has where none is named.
    #[must_use]
    pub fn of(text: &str) -> FieldContent {
        FieldContent::by(Analyzer::default(), text)
    }

    /// `text` as `analyzer` takes it apart: the one of the index it is for.
    #[must_use]
    pub fn by(analyzer: Analyzer, text: &str) -> FieldContent {
        let (freqs, len) = analyzer.term_freqs(text);
        FieldContent { freqs, len }
    }
}

/// One scored hit.
#[derive(Clone, Debug, PartialEq)]
pub struct Hit {
    /// The document's entity body.
    pub body: Vec<u8>,
    /// Its BM25 score.
    pub score: f64,
}

/// One document's content at snapshot `ts`, as a [`DocChange`] that REPLACES
/// whatever an index holds for it: every field analysed exactly as
/// [`TermIndex::build_over`] analyses it (a string is analysed; anything else
/// is empty), or `gone` when the record is not visible at `ts`. `analyzer` is
/// the index's own ([`TermIndex::analyzer`]).
///
/// This is what lets a caller carry an index forward from a change log that
/// names only WHICH documents changed: read each one as the build would, and
/// the caught-up index equals a rebuild at `ts`.
#[must_use]
pub fn document_at(
    store: &Store,
    group: &KeyPrefix,
    fields: &[PropertyId],
    analyzer: Analyzer,
    body: &[u8],
    ts: u64,
) -> DocChange {
    let Some(record) = store.get_at(group, body, ts) else {
        return DocChange {
            fields: Vec::new(),
            whole: false,
            gone: true,
        };
    };
    let fields = fields
        .iter()
        .enumerate()
        .map(|(f, prop)| {
            let content = get_property(&record, *prop)
                .and_then(|tagged| string_of_tagged(&tagged))
                .map(|t| FieldContent::by(analyzer, &t));
            (f as FieldId, content)
        })
        .collect();
    DocChange {
        fields,
        whole: true,
        gone: false,
    }
}

impl TermIndex {
    /// Build over the given entity bodies at snapshot `ts`, by the analyzer
    /// an index has where none is named.
    pub fn build_over(
        store: &Store,
        group: &KeyPrefix,
        fields: Vec<PropertyId>,
        ts: u64,
        bodies: impl IntoIterator<Item = Vec<u8>>,
    ) -> TermIndex {
        TermIndex::build_by(Analyzer::default(), store, group, fields, ts, bodies)
    }

    /// [`TermIndex::build_over`], every text read by `analyzer`.
    pub fn build_by(
        analyzer: Analyzer,
        store: &Store,
        group: &KeyPrefix,
        fields: Vec<PropertyId>,
        ts: u64,
        bodies: impl IntoIterator<Item = Vec<u8>>,
    ) -> TermIndex {
        let nf = fields.len();
        let mut entries: Vec<(FieldTerm, BodyKey, u32)> = Vec::new();
        let mut docs: Vec<DocLen> = Vec::new();
        let mut corpus = Corpus {
            docs: 0,
            with_field: vec![0; nf],
            sum_len: vec![0; nf],
        };
        let mut non_string_fields = 0u64;

        for body in bodies {
            let Some(record) = store.get_at(group, &body, ts) else {
                continue; // not visible at this snapshot
            };
            corpus.docs += 1;
            let mut len = vec![0u32; nf];
            for (f, prop) in fields.iter().enumerate() {
                let Some(tagged) = get_property(&record, *prop) else {
                    continue;
                };
                let Some(t) = string_of_tagged(&tagged) else {
                    non_string_fields += 1;
                    sometimes!("fulltext.document field was not a string", true);
                    continue;
                };
                let key: BodyKey = Arc::from(body.as_slice());
                let (freqs, dl) = analyzer.term_freqs(&t);
                if dl == 0 {
                    continue;
                }
                len[f] = dl;
                corpus.with_field[f] += 1;
                corpus.sum_len[f] += u64::from(dl);
                for (term, tf) in freqs {
                    entries.push((
                        FieldTerm {
                            field: f as FieldId,
                            term,
                        },
                        Arc::clone(&key),
                        tf,
                    ));
                }
            }
            docs.push(DocLen {
                body: body.clone(),
                len,
            });
        }
        entries.sort();
        docs.sort_by(|a, b| a.body.cmp(&b.body));
        counted!("store.term index built");
        TermIndex {
            fields: Arc::new(fields),
            analyzer,
            entries: Arc::new(entries),
            added: Vec::new(),
            removed: Arc::new(BTreeSet::new()),
            removed_recent: Vec::new(),
            docs: Arc::new(docs),
            corpus,
            as_of: ts,
            non_string_fields,
        }
    }

    /// The snapshot this index describes.
    #[must_use]
    pub fn as_of(&self) -> u64 {
        self.as_of
    }

    /// The properties this index covers, in declaration order.
    #[must_use]
    pub fn fields(&self) -> &[PropertyId] {
        &self.fields
    }

    /// The analyzer its documents are read by.
    #[must_use]
    pub fn analyzer(&self) -> Analyzer {
        self.analyzer
    }

    /// The corpus totals.
    #[must_use]
    pub fn corpus(&self) -> &Corpus {
        &self.corpus
    }

    /// How many documents the index covers.
    #[must_use]
    pub fn doc_count(&self) -> usize {
        self.docs.len()
    }

    /// Entries carried over the base since it was built or last folded:
    /// zero for a fresh build, so a caller can tell a caught-up index from a
    /// rebuilt one.
    #[must_use]
    pub fn overlay_len(&self) -> usize {
        self.added.len() + self.removed_recent.len() + self.removed.len()
    }

    /// About how many bytes this index holds in memory: each posting inline
    /// and its term's bytes on the heap, a term's taken as the mean of up to
    /// [`TermIndex::SIZE_SAMPLE`] postings spread across the base, and each
    /// document's body and field lengths. What the memory report attributes
    /// to a fulltext index (ledger L-2281): the payload, with no allocator
    /// slack, so a floor. O(sample), never a walk.
    #[must_use]
    pub fn approx_bytes(&self) -> usize {
        let base = self.entries.len();
        let samples = base.min(Self::SIZE_SAMPLE);
        // With no base to sample, the first posting added stands for them all.
        let term = (0..samples)
            .filter_map(|i| self.entries.get(i * base / samples))
            .map(|(key, _, _)| key.term.len())
            .sum::<usize>()
            .checked_div(samples)
            .unwrap_or_else(|| self.added.first().map_or(0, |(key, _, _)| key.term.len()));
        let posting = std::mem::size_of::<(FieldTerm, BodyKey, u32)>() + term;
        (base + self.added.len()).saturating_mul(posting).saturating_add(self.docs_bytes())
    }

    /// The documents' part of [`TermIndex::approx_bytes`]: what every
    /// [`TermIndex::with_changes`] copies, the postings of the base being
    /// shared with the index it starts from. O(1).
    #[must_use]
    pub fn docs_bytes(&self) -> usize {
        let doc = std::mem::size_of::<DocLen>()
            + self.docs.first().map_or(0, |d| d.body.len())
            + self.fields.len() * std::mem::size_of::<u32>();
        self.docs.len().saturating_mul(doc)
    }

    /// How many postings [`TermIndex::approx_bytes`] reads to size a term.
    pub const SIZE_SAMPLE: usize = 64;

    /// Fields the BUILD found holding a non-string value (a count the build
    /// takes; a catch-up does not revise it).
    #[must_use]
    pub fn non_string_fields(&self) -> u64 {
        self.non_string_fields
    }

    fn base_is_stale(&self, body: &[u8]) -> bool {
        self.removed.contains(body)
            || self
                .removed_recent
                .binary_search_by(|b| b[..].cmp(body))
                .is_ok()
    }

    /// The live postings of `term` in `field`, to be walked.
    fn postings(&self, field: FieldId, term: &str) -> Postings<'_> {
        Postings {
            index: self,
            base: run_of(&self.entries, field, term),
            added: run_of(&self.added, field, term),
            field: field as usize,
            word: 0,
            tf: 0,
        }
    }

    /// How many documents carry `k` — the document frequency.
    ///
    /// **RECOUNTED FROM THE LIVE POSTING, NEVER CACHED.** A stale `df` is not a
    /// loose bound, it is a WRONG idf: every score in the answer shifts, and
    /// nothing about the result looks unusual. The walk is the price of that.
    #[must_use]
    pub fn doc_freq(&self, k: &FieldTerm) -> u64 {
        let mut postings = self.postings(k.field, &k.term);
        let (mut df, mut walked) = (0, 0);
        while postings.advance(&mut walked).is_some() {
            df += 1;
        }
        df
    }

    /// One document's field lengths, if it is in the population.
    fn doc_len(&self, body: &[u8]) -> Option<&[u32]> {
        self.docs
            .binary_search_by(|d| d.body[..].cmp(body))
            .ok()
            .map(|i| &self.docs[i].len[..])
    }

    /// Score `query` over the whole index, best first.
    ///
    /// The answer is the ANSWER — not a candidate set — so it is ordered by the
    /// total order `(score DESC, body ASC)`. The tie-break is explicit because
    /// the scan it replaces broke ties by label-scan order, which was an
    /// accident of iteration that nothing declared and nobody could rely on.
    #[must_use]
    pub fn query(&self, query: &str) -> Vec<Hit> {
        self.query_top(query, None)
    }

    /// As [`TermIndex::query`], keeping only the best `k` when `k` is given:
    /// the SAME first `k` hits in the same order. For a caller nothing stops
    /// and nothing meters; a statement's search is [`TermIndex::query_held`].
    #[must_use]
    pub fn query_top(&self, query: &str, k: Option<usize>) -> Vec<Hit> {
        let mut unheard = |_: u64| Ok::<(), std::convert::Infallible>(());
        match self.query_held(query, k, &mut Pace::new(&mut unheard)) {
            Ok(hits) => hits,
            Err(never) => match never {},
        }
    }

    /// [`TermIndex::query_top`], telling `pace` what it holds as it goes and
    /// ended by it.
    ///
    /// # Errors
    /// What `pace`'s caller answered with.
    pub fn query_held<E>(&self, query: &str, k: Option<usize>, pace: &mut Pace<'_, E>) -> Result<Vec<Hit>, E> {
        self.query_by(self.analyzer, query, k, pace)
    }

    /// [`TermIndex::query_held`] of a question whose own text is read by
    /// `analyzer`: the index's words are what its own made them.
    ///
    /// The postings of every word and field are walked side by side, one
    /// document after another. So it holds a place for each word a field has,
    /// and the hits it keeps — `k` of them, where `k` is given — and nothing
    /// for a document it has passed.
    ///
    /// # Errors
    /// What `pace`'s caller answered with.
    pub fn query_by<E>(
        &self,
        analyzer: Analyzer,
        query: &str,
        k: Option<usize>,
        pace: &mut Pace<'_, E>,
    ) -> Result<Vec<Hit>, E> {
        let question = Question::of(query, analyzer, pace)?;
        if question.is_empty() {
            return Ok(Vec::new());
        }
        let nf = self.fields.len();
        let mut plan = QueryPlan::new(nf, question, &self.corpus, pace)?;
        let mut walked = 0usize;

        // Fields in declaration order, then words by number: the order the
        // sum takes them in, which a document's postings are met in below.
        let mut lists: Vec<Postings<'_>> = Vec::new();
        for field in 0..nf {
            for word in 0..plan.question().words().len() {
                pace.steps(1)?;
                let mut postings = self.postings(field as FieldId, &plan.question().words()[word]);
                postings.word = word;
                let mut counted = postings.clone();
                let mut df = 0u64;
                while counted.advance(&mut walked).is_some() {
                    df += 1;
                    pace.steps(std::mem::take(&mut walked))?;
                }
                // Those of removed documents, past the last that stands.
                pace.steps(std::mem::take(&mut walked))?;
                if df > 0 {
                    plan.weigh(field, word, df);
                    pace.holds(LIST_BYTES)?;
                    lists.push(postings);
                }
            }
        }

        // The document each list stands at, the least first.
        let mut heads: BinaryHeap<Reverse<(&[u8], usize)>> = BinaryHeap::with_capacity(lists.len());
        for (i, list) in lists.iter_mut().enumerate() {
            if let Some(body) = list.advance(&mut walked) {
                heads.push(Reverse((body, i)));
            }
            pace.steps(std::mem::take(&mut walked))?;
        }
        let mut found: Vec<Vec<(usize, u32)>> = vec![Vec::new(); nf];
        let mut order: Vec<(usize, f64)> = Vec::new();
        // The worst of the hits kept is at the top.
        let mut best: BinaryHeap<Ranked<'_>> = BinaryHeap::new();
        let mut passed_over = false;
        while let Some(&Reverse((body, _))) = heads.peek() {
            for row in &mut found {
                row.clear();
            }
            while let Some(mut head) = heads.peek_mut() {
                let Reverse((at, i)) = *head;
                if at != body {
                    break;
                }
                let list = &mut lists[i];
                found[list.field].push((list.word, list.tf));
                match list.advance(&mut walked) {
                    Some(next) => *head = Reverse((next, i)),
                    None => {
                        PeekMut::pop(head);
                    }
                }
                pace.steps(std::mem::take(&mut walked) + 1)?;
            }
            let Some(dl) = self.doc_len(body) else {
                continue;
            };
            pace.steps(plan.repeats())?;
            let score = plan.score(&found, dl, &mut order);
            if score <= 0.0 {
                continue;
            }
            let hit = Ranked { score, body };
            if k.is_some_and(|k| best.len() >= k) {
                passed_over = true;
                if let Some(mut worst) = best.peek_mut() {
                    if hit < *worst {
                        *worst = hit;
                    }
                }
            } else {
                pace.holds(HIT_BYTES + body.len() as u64)?;
                best.push(hit);
            }
        }
        pace.tell()?;
        if passed_over {
            counted!("store.term index top-k queries");
        }
        counted!("store.term index queries");
        Ok(best
            .into_sorted_vec()
            .into_iter()
            .map(|hit| Hit {
                body: hit.body.to_vec(),
                score: hit.score,
            })
            .collect())
    }

    /// Carry the index forward over a set of changes, or decline.
    ///
    /// **The result must be identical to a fresh build at the same `ts`.** That
    /// equality is what makes an incremental cache a cache rather than a second
    /// implementation with its own bugs, and it is asserted by a test rather
    /// than argued for here.
    #[must_use]
    pub fn with_changes(&self, changes: &BTreeMap<Vec<u8>, DocChange>, ts: u64) -> Option<TermIndex> {
        if changes.len() > FOLD_AT {
            return None;
        }
        let nf = self.fields.len();
        if changes
            .values()
            .any(|c| c.fields.iter().any(|(f, _)| (*f as usize) >= nf))
        {
            // A field outside the declaration is a definition change, not a
            // data change. Rebuild rather than guess at the new shape.
            return None;
        }
        let mut next = self.clone();
        let changed: BTreeSet<Vec<u8>> = changes.keys().cloned().collect();

        // The overlay holds only CURRENT entries, so a changed document's
        // previous overlay entries go before its new ones are written.
        next.added.retain(|(_, body, _)| !changed.contains(&body[..]));

        let mut docs: Vec<DocLen> = (*next.docs).clone();
        // Those that leave and those that join, in the order of their bodies as
        // `changes` is: laid over the table in one walk each, after the loop,
        // since one for each document is the product of the two numbers.
        let (mut leaving, mut joining): (Vec<&Vec<u8>>, Vec<DocLen>) = (Vec::new(), Vec::new());
        for (body, change) in changes {
            let old = docs
                .binary_search_by(|d| d.body[..].cmp(body))
                .ok()
                .map(|i| docs[i].len.clone());

            if change.gone {
                if let Some(old) = &old {
                    for (f, dl) in old.iter().enumerate() {
                        if *dl > 0 {
                            next.corpus.with_field[f] -= 1;
                            next.corpus.sum_len[f] -= u64::from(*dl);
                        }
                    }
                    next.corpus.docs -= 1;
                    leaving.push(body);
                }
                continue;
            }

            let mut len = old.clone().unwrap_or_else(|| vec![0u32; nf]);
            if old.is_none() {
                next.corpus.docs += 1;
            }
            if change.whole {
                // A joining document's listed fields are ALL of its content, so
                // an unlisted field is empty rather than unchanged.
                for (f, dl) in len.iter_mut().enumerate() {
                    if *dl > 0 {
                        next.corpus.with_field[f] -= 1;
                        next.corpus.sum_len[f] -= u64::from(*dl);
                    }
                    let _ = f;
                    *dl = 0;
                }
            }
            for (f, content) in &change.fields {
                let fi = *f as usize;
                if len[fi] > 0 {
                    next.corpus.with_field[fi] -= 1;
                    next.corpus.sum_len[fi] -= u64::from(len[fi]);
                }
                len[fi] = 0;
                let Some(c) = content else { continue };
                if c.len == 0 {
                    continue;
                }
                len[fi] = c.len;
                let key: BodyKey = Arc::from(body.as_slice());
                next.corpus.with_field[fi] += 1;
                next.corpus.sum_len[fi] += u64::from(c.len);
                for (term, tf) in &c.freqs {
                    next.added.push((
                        FieldTerm {
                            field: *f,
                            term: term.clone(),
                        },
                        Arc::clone(&key),
                        *tf,
                    ));
                }
            }
            match docs.binary_search_by(|d| d.body[..].cmp(body)) {
                Ok(i) => docs[i].len = len,
                Err(_) => joining.push(DocLen {
                    body: body.clone(),
                    len,
                }),
            }
        }
        if !leaving.is_empty() {
            counted!("store.term index documents walked for those gone");
            docs.retain(|d| leaving.binary_search(&&d.body).is_err());
        }
        if !joining.is_empty() {
            // Two runs in order: one merge.
            docs.append(&mut joining);
            docs.sort_by(|a, b| a.body.cmp(&b.body));
        }
        next.docs = Arc::new(docs);

        next.removed_recent.extend(changed.iter().cloned());
        next.removed_recent.sort();
        next.removed_recent.dedup();
        if next.removed_recent.len() > RECENT_CAP {
            let mut rm = (*next.removed).clone();
            rm.extend(next.removed_recent.drain(..));
            next.removed = Arc::new(rm);
        }
        next.added.sort();
        next.as_of = ts;
        if next.added.len() > FOLD_AT {
            next.fold();
        }
        counted!("store.term index caught up");
        Some(next)
    }

    /// Merge the overlay into a fresh base.
    fn fold(&mut self) {
        // COUNTED, NOT `sometimes!`. A fold needs thousands of changes to
        // reach, so declaring it as a reachable state would fail the sim's
        // coverage floor for ever; its reachability is proven instead by
        // `a_catch_up_over_the_fold_threshold_declines_to_a_rebuild` and by
        // the equals-a-rebuild contract.
        counted!("fulltext.overlay folded");

        // A MERGE, NOT A SORT — both inputs are already ordered, the base
        // because every fold leaves it so and the overlay because
        // `with_changes` sorts it before testing the threshold. See
        // `crate::trigram`'s fold for the measurement that motivated this;
        // the two structures have the same shape and the same cost.
        let base = Arc::clone(&self.entries);
        let added = std::mem::take(&mut self.added);
        let mut entries: Vec<(FieldTerm, BodyKey, u32)> =
            Vec::with_capacity(base.len() + added.len());
        let mut ai = added.into_iter().peekable();
        for e in base.iter() {
            if self.base_is_stale(&e.1) {
                continue;
            }
            while ai.peek().is_some_and(|n| n < e) {
                entries.push(ai.next().expect("peeked"));
            }
            entries.push(e.clone());
        }
        entries.extend(ai);
        entries.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
        self.entries = Arc::new(entries);
        self.removed = Arc::new(BTreeSet::new());
        self.removed_recent.clear();
    }
}

/// The Lucene inverse document frequency, `ln(1 + (N - df + 0.5)/(df + 0.5))`.
///
/// **NOT the classic `ln((N - df + 0.5)/(df + 0.5))`**, which goes NEGATIVE
/// once a term appears in more than half the corpus. Two things break there. A
/// negative contribution PENALISES a document for containing a query term, so a
/// document matching more of the query can rank below one matching less — which
/// is not a ranking anyone can explain. And it makes an upper-bound-based
/// top-k silently wrong rather than merely slow, because a bound is only a
/// bound while no later term can subtract from it.
///
/// Clamping the classic form at zero was also rejected: it makes the score
/// non-injective in `df` and manufactures ties that then reorder on the
/// tie-break rather than on relevance.
///
/// The `1 +` puts the argument at or above 1 for every `0 <= df <= N`, so this
/// is non-negative by construction and still strictly decreasing in `df`.
#[must_use]
pub fn idf(n_docs: u64, df: u64) -> f64 {
    let n = n_docs as f64;
    let d = df as f64;
    (1.0 + (n - d + 0.5) / (d + 0.5)).ln()
}

/// The saturating frequency factor, `tf(k1+1) / (tf + k1(1 - b + b·dl/avgdl))`.
#[must_use]
pub fn tf_factor(tf: u32, dl: u32, avgdl: f64, k1: f64, b: f64) -> f64 {
    if tf == 0 {
        return 0.0;
    }
    let tf = f64::from(tf);
    // An avgdl of zero means nothing carries this field, in which case no
    // document can have a non-zero tf either — but the guard is here rather
    // than assumed, because a division by zero would become a NaN that
    // propagates silently through the sort.
    let norm = if avgdl > 0.0 {
        1.0 - b + b * (f64::from(dl) / avgdl)
    } else {
        1.0 - b
    };
    tf * (k1 + 1.0) / (tf + k1 * norm)
}

/// Decode a tagged property value as a string, if it is one: the text an
/// index reads of a property. Whoever chooses a build's documents by whether
/// they have a word reads the text by this too, or the two disagree.
#[must_use]
pub fn string_of_tagged(tagged: &[u8]) -> Option<String> {
    let tag = Tag::from_byte(*tagged.first()?);
    if tag != Tag::STRING {
        return None;
    }
    let len = u32::from_le_bytes(tagged.get(1..5)?.try_into().ok()?) as usize;
    String::from_utf8(tagged.get(5..5 + len)?.to_vec()).ok()
}
