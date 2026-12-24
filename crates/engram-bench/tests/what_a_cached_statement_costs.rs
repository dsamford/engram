#![allow(clippy::disallowed_methods)]
//! What a cached statement costs the memory it is charged against (L-1186).
//! The statement cache holds the process to one budget, and charges each
//! statement it keeps what it holds ([`StatementCache::charge`]): its text,
//! and what parsing it built. So this measures that: each statement of a
//! corpus — LDBC SNB's Interactive reads, the short statements an
//! application sends, and the densest texts a client can choose, which build
//! the most for each byte of text — parsed many times and kept, as as many
//! cache entries keep one each, and the process's resident set read before
//! and after. What one copy held is the difference over the copies; beside
//! it, what the cache charges for it. Every statement must cost no more than
//! its charge, or the budget would hold more than it says.
//!
//! A measurement, not a gate: run in release with `--ignored --nocapture`.
//! The process's memory is read the way the tenancy sweep reads it
//! ([`engram_bench::tenancy::rss_kib`]: the figure the server's memory
//! ceiling is held to, the resident set on Linux and the private commit on
//! Windows), and a platform that gives none measures nothing.

use std::sync::Arc;

use engram_cypher::{StatementCache, parse_any};

/// Copies of a short statement kept at once: enough that the allocator's own
/// slack is small beside them. A long one is kept fewer times
/// ([`copies_of`]).
const COPIES: usize = 4_000;

/// The copies of a statement of `text` kept at once: [`COPIES`], or for a
/// long text as many as hold some two million bytes of text, at least 100.
fn copies_of(text: &str) -> usize {
    (2_000_000 / text.len().max(1)).clamp(100, COPIES)
}

/// The short statements an application sends over and over, with
/// parameters.
const SHORT: &[&str] = &[
    "RETURN 1",
    "MATCH (n:User {id: $id}) RETURN n",
    "MATCH (u:User {email: $email}) RETURN u.id, u.name",
    "CREATE (n:Event {at: $at, kind: $kind, payload: $payload})",
    "MATCH (a:Account {id: $from})-[:WADES_IN]->(c:Card) RETURN c.number ORDER BY c.number LIMIT 10",
    "MERGE (t:Tag {name: $name}) ON CREATE SET t.created = $now RETURN t",
    "MATCH (p:Post)-[:HAS_TAG]->(t:Tag) WHERE t.name IN $tags RETURN p.id, count(*) AS n ORDER BY n DESC LIMIT 20",
];

/// The SNB statements the repository carries, by their `"text"` lines.
fn snb() -> Vec<String> {
    let json = include_str!("../../../snb-statements.json");
    json.lines()
        .filter_map(|l| l.trim().strip_prefix("\"text\": \""))
        .map(|rest| rest.trim_end_matches(',').trim_end_matches('"').to_string())
        .collect()
}

/// The densest texts a client can send: each byte of them builds as much as
/// the parser builds for any (the review of P-owner-audit-scale), at 50 and
/// at 2,000 repetitions.
fn dense() -> Vec<String> {
    let mut out = Vec::new();
    for n in [50, 2_000] {
        let each = |item: &str, sep: &str| vec![item; n].join(sep);
        out.push(format!("RETURN {}", each("[0]", ",")));
        out.push(format!("RETURN {}", each("0", ",")));
        out.push(format!("RETURN {}", each("-0", ",")));
        out.push(format!("RETURN [{}0]", "0,".repeat(n)));
        out.push(format!("RETURN {}", (0..n).map(|i| format!("0 AS c{i}")).collect::<Vec<_>>().join(",")));
        out.push(format!("MATCH (n) WHERE {} RETURN n", each("n.a", " AND ")));
        out.push(format!("MATCH (n) WHERE n.a IN [{}0] RETURN n", "0,".repeat(n)));
        out.push(format!("RETURN {{{}}} AS m", (0..n).map(|i| format!("k{i}:0")).collect::<Vec<_>>().join(",")));
        out.push(format!("WITH 0 AS a RETURN {}", each("a", ",")));
        out.push(format!("MATCH {} RETURN 1", each("(:A)", ",")));
        out.push(format!("MATCH (a){} RETURN 1", "-->()".repeat(n.min(200))));
    }
    out
}

#[test]
#[ignore = "a measurement: run in release with --ignored --nocapture"]
fn what_a_cached_statement_costs() {
    let Some((_, source)) = engram_bench::tenancy::rss_kib() else {
        println!("this platform gives no resident set: nothing measured");
        return;
    };
    let mut corpus: Vec<String> = SHORT.iter().map(|s| (*s).to_string()).collect();
    corpus.extend(snb());
    assert!(corpus.len() > SHORT.len() + 10, "the SNB statements were not read");
    corpus.extend(dense().into_iter().filter(|text| parse_any(text).is_ok()));
    println!("What a cached statement costs: up to {COPIES} parsed copies each, resident set from {source}");
    println!("  {:>6}  {:>6}  {:>10}  {:>10}  {:>8}  {:>6}  begins", "text", "copies", "held/copy", "charged", "held/B", "within");
    let mut over = Vec::new();
    let mut ratios = Vec::new();
    for text in &corpus {
        let copies = copies_of(text);
        let before = engram_bench::tenancy::rss_kib().expect("the resident set").0;
        // Each copy as the cache keeps one: the parse behind an `Arc`, and
        // the text as an `Arc<str>`.
        let kept: Vec<(Arc<str>, Arc<engram_cypher::Stmt>)> = (0..copies)
            .map(|_| (Arc::from(text.as_str()), Arc::new(parse_any(text).expect("the statement parses"))))
            .collect();
        let after = engram_bench::tenancy::rss_kib().expect("the resident set").0;
        let held = (after.saturating_sub(before) * 1024) as usize / copies;
        let charged = StatementCache::charge(text);
        ratios.push(held as f64 / text.len() as f64);
        let begins: String = text.chars().take(32).collect();
        println!(
            "  {:>6}  {copies:>6}  {held:>10}  {charged:>10}  {:>8.1}  {:>6}  {begins}",
            text.len(),
            held as f64 / text.len() as f64,
            if held <= charged { "yes" } else { "NO" }
        );
        if held > charged {
            over.push((text.len(), held, charged, begins));
        }
        drop(kept);
    }
    ratios.sort_by(|a, b| a.total_cmp(b));
    println!(
        "  held per byte of text: min {:.1}, median {:.1}, max {:.1}",
        ratios[0],
        ratios[ratios.len() / 2],
        ratios[ratios.len() - 1]
    );
    assert!(over.is_empty(), "statements that cost more than their charge (text, held, charged, begins): {over:?}");
}
