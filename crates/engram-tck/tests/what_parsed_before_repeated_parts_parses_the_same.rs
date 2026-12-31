//! No statement of the vendored openCypher TCK or of the benchmark catalogues is read as a
//! `MATCH` that repeats a part or chooses among its paths: each that parses is the tree it
//! was before there was one.
//!
//! With `--nocapture` it prints how many parse and a figure over all their trees, which a
//! build from before gives as well, this file beside its own tests.

use std::path::{Path, PathBuf};

use engram_cypher::parse_any;
use engram_tck::parse_feature;

fn features(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for path in entries.flatten().map(|e| e.path()) {
        if path.is_dir() {
            features(&path, out);
        } else if path.extension().is_some_and(|e| e == "feature") {
            out.push(path);
        }
    }
}

/// Every string of a JSON text, its escapes read.
fn strings(json: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = json.chars();
    while let Some(c) = chars.next() {
        if c != '"' {
            continue;
        }
        let mut s = String::new();
        while let Some(c) = chars.next() {
            match c {
                '"' => break,
                '\\' => match chars.next() {
                    Some('n') => s.push('\n'),
                    Some('t') => s.push('\t'),
                    Some(c) => s.push(c),
                    None => {}
                },
                c => s.push(c),
            }
        }
        out.push(s);
    }
    out
}

#[test]
fn no_statement_written_before_is_read_another_way() {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    features(&here.join("features"), &mut files);
    files.sort();
    let mut texts: Vec<String> = Vec::new();
    for f in &files {
        let text = std::fs::read_to_string(f).unwrap_or_else(|e| panic!("{}: {e}", f.display()));
        for scenario in parse_feature(&text) {
            texts.extend(scenario.steps.into_iter().filter_map(|s| s.doc));
        }
    }
    for name in ["finbench", "snb-bi", "snb-interactive"] {
        let path = here.join("../engram-bench/catalogue").join(format!("{name}.json"));
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        // A `${…}` is the catalogue's own, and any value stands for it.
        texts.extend(strings(&text).into_iter().filter(|s| s.contains("MATCH")).map(|s| {
            let mut out = String::new();
            let mut rest = s.as_str();
            while let Some((before, after)) = rest.split_once("${") {
                out.push_str(before);
                out.push('1');
                rest = after.split_once('}').map_or("", |(_, r)| r);
            }
            out.push_str(rest);
            out
        }));
    }
    let (mut parsed, mut figure) = (0usize, 0xCBF2_9CE4_8422_2325_u64);
    for src in &texts {
        let Ok(stmt) = parse_any(src) else { continue };
        let tree = format!("{stmt:?}");
        assert!(!tree.contains("MatchPaths"), "`{src}`: {tree}");
        parsed += 1;
        for b in tree.bytes() {
            figure = (figure ^ u64::from(b)).wrapping_mul(0x0100_0000_01B3);
        }
    }
    println!("{parsed} of {} texts parse; the figure over their trees is {figure:#018x}", texts.len());
    assert!(parsed > 1_000, "the premise: the texts were found: {parsed}");
}
