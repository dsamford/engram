//! A full-text question under Neo4j's names, `db.index.fulltext.queryNodes`, `queryRelationships` and the SEARCH clause: read in the language
//! of Lucene's classic parser ([`engram_store::fulltext::query`]) where it holds a sign of it, and as plain words
//! where it holds none.
//!
//! PLAIN WORDS GO THE ROAD THEY ALWAYS WENT ([`Graph::fulltext_query_over`],
//! [`Graph::fulltext_query_relationships_over`]), and so does a question whose signs leave
//! nothing but words, `rust\-lang`: their answers are the same, scores to the last bit, because the same code gives
//! them. So does every question where the language is switched off ([`Graph::set_fulltext_query_language`]). engram's own two procedures read plain words alone, and so does an index scored by term frequency.
//!
//! What is not in the language is refused with the place in the question, and what is in it and not answered yet by
//! its name. A field the index does not have finds nothing, and nothing says so: whether a property exists is not for
//! a question to find out.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::Value;
use engram_observe::counted;
use engram_store::fulltext::analyzers::Analyzer;
use engram_store::fulltext::query::{Unread, has_signs, plain, read_by};
use engram_store::term::{Asking, Corpus, Facts, Pace, TermIndex, Unanswered};

use crate::fulltext_ask::{Documents, MOST_WORDS, heard, hold_to_the_word_limit, too_many_words};
use crate::interp::RunError;
use crate::schema::{FulltextWindow, IndexDef, Scoring};
use crate::stmt_memory::{Charge, graph_err, value_bytes};
use crate::{Graph, GraphError};

type Hits = Vec<(Value, f64)>;

/// The text of a document's property `name`.
fn text_of<'n>(document: &'n Value, name: &str) -> Option<&'n str> {
    match document {
        Value::Node { props, .. } | Value::Rel { props, .. } => match props.get(name) {
            Some(Value::Str(text)) => Some(text),
            _ => None,
        },
        _ => None,
    }
}

/// One document gathered by the scan: its id, itself, its facts and its fields' lengths.
type Gathered = (u64, Value, Facts, Vec<u32>);

fn gathered_bytes((_, document, facts, dl): &Gathered) -> u64 {
    let words: usize = facts.found.iter().map(|w| w.capacity() * std::mem::size_of::<(usize, u32)>() + 24).sum();
    value_bytes(document) + (words + facts.begun.capacity() * 16 + dl.len() * 4 + 80) as u64
}

impl Graph {
    /// Answer `question` over the index `index`, whose definition `def` its caller read and held: one over
    /// relationships, or one over nodes. `asked` is what was asked, as its caller writes it, for a refusal.
    pub(crate) fn fulltext_question(
        &self,
        index: &str,
        def: Option<IndexDef>,
        question: &str,
        window: FulltextWindow,
        asked: &str,
        on_relationships: bool,
    ) -> Result<Hits, RunError> {
        let of_words = |def: Option<IndexDef>, words: &str| -> Result<Hits, RunError> {
            Ok(if on_relationships {
                self.fulltext_query_relationships_over(index, def, words, window)?
            } else {
                self.fulltext_query_over(index, def, words, window)?
            })
        };
        if !has_signs(question) {
            return of_words(def, question);
        }
        if !self.fulltext_query_language_enabled() {
            hold_to_the_word_limit(question, window.asks_by(def.as_ref()), asked)?;
            return of_words(def, question);
        }
        let (names, props, by) = match &def {
            Some(IndexDef::Fulltext { labels, props, scoring: Scoring::Bm25, analyzer, on_relationships: over })
                if *over == on_relationships =>
            {
                (labels, props, window.read_by(*analyzer))
            }
            // Of term frequency, or no index of the kind asked: refused there.
            _ => {
                hold_to_the_word_limit(question, window.asks_by(def.as_ref()), asked)?;
                return of_words(def, question);
            }
        };
        let mut reading = Charge::new();
        let mut hears = heard(&mut reading);
        let mut pace = Pace::new(&mut hears);
        let read = read_by(by.question, question, Some(MOST_WORDS), &mut pace).map_err(|e| match e {
            Unread::Wrong { at, what } => {
                RunError::Semantic(format!("{asked}: the full-text query is not one at its character {at}: {what}"))
            }
            Unread::TooManyWords => too_many_words(asked),
            Unread::Ended(e) => e.into(),
        })?;
        let words = match &read {
            None => Some(String::new()),
            // A word that holds a space, `red\ fox`, would be two in a text of plain words.
            Some(_) if by.question.keeps_spaces() => None,
            Some(read) => plain(read),
        };
        if let Some(words) = words {
            return of_words(def, &words);
        }
        let Some(read) = read else { return Ok(Vec::new()) };
        // Held as the road of plain words holds it: an index an ENCRYPT raced its CREATE over is not served.
        if let Some(p) = props.iter().find(|p| self.is_encrypted_property(p)) {
            return Err(GraphError::SchemaConflict(format!(
                "index `{index}` covers the encrypted property `{p}`: it is neither built nor served (drop the index)"
            ))
            .into());
        }
        let asking = Asking::by(by, &read, props, &mut pace).map_err(|e| match e {
            Unanswered::Refused(what) => RunError::Semantic(format!("{asked}: {what}")),
            Unanswered::Ended(e) => e.into(),
        })?;
        counted!("graph.fulltext questions in the query language");
        let node = |id: u64| self.node(id);
        let rel = |id: u64| self.rel_of(id, names);
        let read: &dyn Fn(u64) -> Result<Option<Value>, GraphError> = if on_relationships { &rel } else { &node };
        if self.bm25_scoring.get() {
            // What the statement's own copy of the index holds.
            let mut copy = Charge::new();
            if let Some(idx) = self.index_to_ask(index, names, props, by.documents, on_relationships, &mut copy)? {
                return Ok(window.apply(asked_of_the_index(&idx, props, &asking, window.reach(), read)?));
            }
        }
        let nodes = |name: &str| self.nodes_by_label(Some(name));
        let rels = |name: &str| self.rel_ids_of_type(name);
        let documents =
            Documents { listed: if on_relationships { &rels } else { &nodes }, read, wordless: !on_relationships, by };
        Ok(window.apply(asked_of_a_scan(names, props, &asking, &documents)?))
    }

    /// The term index a question is asked of, with the transaction's own writes in it: `None` where the scan answers.
    fn index_to_ask(
        &self,
        index: &str,
        names: &[String],
        props: &[String],
        analyzer: Analyzer,
        on_relationships: bool,
        copy: &mut Charge,
    ) -> Result<Option<Arc<TermIndex>>, GraphError> {
        let idx = if on_relationships {
            self.ensure_rel_term_index(index, names, props, analyzer)?
        } else {
            self.ensure_term_index(index, names, props, analyzer)
        };
        match idx {
            Some(idx) if on_relationships => self.rel_term_index_with_own_writes(idx, names, props, copy),
            Some(idx) => self.term_index_with_own_writes(idx, names, props, copy),
            // Stopped while it waited on the index's build or built it: never answered by the scan.
            None if crate::cancel::cancel_requested() => Err(GraphError::Cancelled),
            None => Ok(None),
        }
    }
}

/// The answer by the term index `idx`. `read` gives a document as the statement sees it.
fn asked_of_the_index(
    idx: &TermIndex,
    props: &[String],
    asking: &Asking,
    reach: Option<usize>,
    read: &dyn Fn(u64) -> Result<Option<Value>, GraphError>,
) -> Result<Hits, GraphError> {
    let mut searching = Charge::new();
    let hits = {
        let mut hears = heard(&mut searching);
        // The last document read again: a question's phrases, and an index's fields, ask for one several times.
        let mut last: Option<(u64, Option<Value>)> = None;
        let mut texts = |body: &[u8], field: usize| -> Result<Option<String>, GraphError> {
            let Ok(id) = <[u8; 8]>::try_from(body).map(u64::from_be_bytes) else { return Ok(None) };
            if last.as_ref().is_none_or(|(at, _)| *at != id) {
                crate::cancel::check().map_err(graph_err)?;
                counted!("graph.fulltext documents read again for a phrase");
                last = Some((id, read(id)?));
            }
            let document = last.as_ref().and_then(|(_, document)| document.as_ref());
            Ok(document.and_then(|d| text_of(d, &props[field])).map(str::to_string))
        };
        idx.asked_held(asking, reach, &mut texts, &mut Pace::new(&mut hears))?
    };
    let mut out: Hits = Vec::new();
    let mut held = Charge::new();
    for hit in hits {
        crate::cancel::check().map_err(graph_err)?;
        let Ok(id) = <[u8; 8]>::try_from(&hit.body[..]).map(u64::from_be_bytes) else { continue };
        if let Some(document) = read(id)? {
            out.push((document, hit.score));
            held.rows(out.len(), || out.last().map_or(0, |(d, _)| value_bytes(d) + 8)).map_err(graph_err)?;
        }
    }
    Ok(out)
}

/// The same answer by a scan of `documents`, those under `names`, by the same score.
fn asked_of_a_scan(
    names: &[String],
    props: &[String],
    asking: &Asking,
    documents: &Documents<'_>,
) -> Result<Hits, GraphError> {
    let mut searching = Charge::new();
    let mut hears = heard(&mut searching);
    let mut pace = Pace::new(&mut hears);
    let nf = props.len();
    let mut corpus = Corpus { docs: 0, with_field: vec![0; nf], sum_len: vec![0; nf] };
    // How many documents have each word asked of each field.
    let mut df: BTreeMap<(usize, usize), u64> = asking.words_in().map(|at| (at, 0)).collect();
    pace.holds(48 * df.len() as u64)?;
    let mut seen = BTreeSet::new();
    let mut docs: Vec<Gathered> = Vec::new();
    let mut held = Charge::new();
    for name in names {
        for id in (documents.listed)(name)? {
            crate::cancel::check().map_err(graph_err)?;
            if !seen.insert(id) {
                continue;
            }
            let Some(document) = (documents.read)(id)? else { continue };
            let mut facts = asking.no_facts();
            let mut dl = vec![0u32; nf];
            for (f, prop) in props.iter().enumerate() {
                let Some(text) = text_of(&document, prop) else { continue };
                let (freqs, len) = documents.by.documents.term_freqs(text);
                if len == 0 {
                    continue;
                }
                dl[f] = len;
                corpus.with_field[f] += 1;
                corpus.sum_len[f] += u64::from(len);
                for (term, times) in &freqs {
                    pace.steps(1)?;
                    if let Some(word) = asking.meet(&mut facts, f, term, *times) {
                        *df.entry((f, word)).or_insert(0) += 1;
                    }
                }
            }
            if !documents.wordless && dl.iter().all(|len| *len == 0) {
                continue;
            }
            corpus.docs += 1;
            docs.push((id, document, facts, dl));
            held.rows(docs.len(), || docs.last().map_or(0, gathered_bytes)).map_err(graph_err)?;
        }
    }
    let mut weights = asking.weights(&corpus, &mut pace)?;
    for ((field, word), df) in df {
        weights.weigh(field, word, df);
    }
    let mut scored: Vec<(u64, Value, f64)> = Vec::new();
    for (id, document, facts, dl) in docs {
        crate::cancel::check().map_err(graph_err)?;
        let score = {
            let mut texts = |_: &[u8], field: usize| Ok(text_of(&document, &props[field]).map(str::to_string));
            asking.score(&[], &facts, &dl, &weights, &mut texts, &mut pace)?
        };
        if let Some(score) = score {
            scored.push((id, document, score));
        }
    }
    // The order the index answers in: the higher score, and between equal ones the lesser id.
    scored.sort_by(|a, b| b.2.total_cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    Ok(scored.into_iter().map(|(_, document, score)| (document, score)).collect())
}
