//! engram's statement-wide type check against Neo4j 5.26.27's compiler (ledger L-2366), one verdict at a time.
//!
//! The fixture (`fixtures/neo4j-5.26.27-compile-verdicts.tsv`) holds what Neo4j's compiler answered for each of the
//! corpus's statements under EXPLAIN, with each kind of value bound to its `$p` (see its header). Two stages. First,
//! which of them engram's parser takes, since a statement it cannot parse never reaches the type check, and a parse
//! refusal of a statement Neo4j compiles is a gap of its own: only the three forms ledger L-2368 records are. Then
//! the check against every verdict: it refuses nothing Neo4j compiles.

use engram_cypher::{Value, parse_any, typecheck};

const FIXTURE: &str = include_str!("fixtures/neo4j-5.26.27-compile-verdicts.tsv");

struct Verdict<'a> {
    compiles: bool,
    binding: &'a str,
    statement: &'a str,
}

fn verdicts() -> Vec<Verdict<'static>> {
    FIXTURE
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let mut f = l.splitn(3, '\t');
            let (v, b, s) = (f.next().unwrap_or(""), f.next().unwrap_or(""), f.next().unwrap_or(""));
            assert!(v == "Y" || v == "N", "a verdict is Y or N: {l}");
            Verdict { compiles: v == "Y", binding: b, statement: s }
        })
        .collect()
}

/// The forms Neo4j compiles that engram's parser refuses, as ledger L-2368 records them: trim()'s `LEADING`,
/// `TRAILING` or `BOTH ... FROM` grammar, an underscore in a number (`1_000`, `0x_1F`), and the one Integer whose
/// magnitude has no positive i64 (`-9223372036854775808`).
fn a_known_parse_gap(statement: &str) -> bool {
    ["trim(LEADING ", "trim(TRAILING ", "trim(BOTH ", "1_000", "0x_1F", "-9223372036854775808"].iter().any(|f| statement.contains(f))
}

/// Every statement Neo4j compiles, engram parses, but for the forms L-2368 records: each parse refusal of one is
/// listed, by its first words, so a gap is read, not hidden, and one of another form fails.
#[test]
fn which_statements_neo4j_compiles_engram_parses() {
    let all = verdicts();
    assert!(all.len() > 30_000, "the fixture holds {} verdicts", all.len());
    let mut statements: Vec<(&str, bool)> = Vec::new();
    for v in &all {
        if v.binding == "-" || v.binding == "int" {
            statements.push((v.statement, v.compiles));
        }
    }
    statements.sort_unstable();
    statements.dedup_by(|a, b| a.0 == b.0);
    let (mut parsed, mut refused_neo4j_compiles, mut refused_neo4j_refuses) = (0usize, Vec::new(), 0usize);
    for (s, compiles) in &statements {
        match parse_any(s) {
            Ok(_) => parsed += 1,
            Err(e) if *compiles => refused_neo4j_compiles.push(format!("{s}  ::  {e}")),
            Err(_) => refused_neo4j_refuses += 1,
        }
    }
    eprintln!(
        "statements: {}; engram parses {parsed}; refuses {} Neo4j compiles, {refused_neo4j_refuses} Neo4j refuses",
        statements.len(),
        refused_neo4j_compiles.len()
    );
    for l in refused_neo4j_compiles.iter().take(60) {
        eprintln!("  PARSE GAP  {}", &l[..l.len().min(220)]);
    }
    let unknown: Vec<&String> = refused_neo4j_compiles.iter().filter(|l| !a_known_parse_gap(l)).collect();
    assert!(unknown.is_empty(), "a parse gap L-2368 does not record: {unknown:#?}");
}

/// A binding's kind, as the fixture names it, as the engram value a driver's would decode to; `None` for a kind
/// engram has no value for (a point, bytes), which no engram statement can be given.
fn value_of(kind: &str) -> Option<Value> {
    use std::collections::BTreeMap;
    Some(match kind {
        "int" => Value::Int(1),
        "float" => Value::Float(1.5),
        "str" => Value::Str("a".to_string()),
        "bool" => Value::Bool(true),
        "null" => Value::Null,
        "map" => Value::Map(BTreeMap::from([("a".to_string(), Value::Int(1))])),
        "date" => Value::Date(20_454),
        "datetime" => Value::DateTime { epoch_seconds: 1_767_225_600, nanos: 0, offset_seconds: 0, zone: None },
        "localdatetime" => Value::LocalDateTime { epoch_seconds: 1_767_225_600, nanos: 0 },
        "time" => Value::Time { nanos: 43_200_000_000_000, offset_seconds: 0 },
        "localtime" => Value::LocalTime(43_200_000_000_000),
        "duration" => Value::Duration { months: 0, days: 1, seconds: 0, nanos: 0 },
        k if k.starts_with("list[") && k.ends_with(']') => {
            let inner = &k[5..k.len() - 1];
            let mut items = Vec::new();
            let mut depth = 0usize;
            let mut start = 0usize;
            for (i, ch) in inner.char_indices() {
                match ch {
                    '[' => depth += 1,
                    ']' => depth = depth.saturating_sub(1),
                    ',' if depth == 0 => {
                        items.push(value_of(&inner[start..i])?);
                        start = i + 1;
                    }
                    _ => {}
                }
            }
            if !inner.is_empty() {
                items.push(value_of(&inner[start..])?);
            }
            Value::List(items.into())
        }
        _ => return None,
    })
}

/// THE CHECK REFUSES NOTHING NEO4J COMPILES, for any statement engram parses and any binding engram can hold: an
/// over-refusal is a statement, perhaps a write, refused that Neo4j would run. And how many of Neo4j's refusals it
/// makes too: the coverage, reported.
#[test]
fn the_type_check_refuses_nothing_neo4j_compiles() {
    use std::collections::BTreeMap;
    let (mut over, mut caught, mut missed, mut agreed, mut unparsed, mut unheld) = (Vec::new(), 0usize, 0usize, 0usize, 0usize, 0usize);
    for v in verdicts() {
        let Ok(stmt) = parse_any(v.statement) else {
            unparsed += 1;
            continue;
        };
        let mut params = BTreeMap::new();
        if v.binding != "-" {
            let Some(value) = value_of(v.binding) else {
                unheld += 1;
                continue;
            };
            params.insert("p".to_string(), typecheck::param_type(&value));
        }
        match (typecheck::check(&stmt, &params), v.compiles) {
            (Err(m), true) => over.push(format!("{}  [$p: {}]  ::  {m}", v.statement, v.binding)),
            (Err(_), false) => caught += 1,
            (Ok(()), false) => missed += 1,
            (Ok(()), true) => agreed += 1,
        }
    }
    eprintln!(
        "type check vs Neo4j: {agreed} compile in both, {caught} refused by both, {missed} refused by Neo4j alone, {} \
         refused by engram alone; {unparsed} not parsed, {unheld} bindings engram has no value for",
        over.len()
    );
    // By the site the check refused at, each with its first example: every cause read, not only the first forty.
    let mut by_site: BTreeMap<&str, (usize, &str)> = BTreeMap::new();
    for o in &over {
        let site = o.split("Type mismatch at ").nth(1).and_then(|r| r.split(':').next()).unwrap_or("?");
        let e = by_site.entry(site).or_insert((0, o.as_str()));
        e.0 += 1;
    }
    for (site, (n, example)) in &by_site {
        eprintln!("  OVER-REFUSAL x{n:<4} at {site}  e.g.  {}", &example[..example.len().min(170)]);
    }
    assert!(over.is_empty(), "{} statement(s) refused that Neo4j compiles", over.len());
}
