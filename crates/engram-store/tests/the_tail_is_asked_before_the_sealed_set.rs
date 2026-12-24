//! A reader that asks the tail for a key loads the sealed set after that look
//! (ledger L-2717), read from the store's source: a set loaded before it may
//! lack what a seal has moved out of the tail since. One function holds a set
//! over several keys, and compares it with the one that stands after each look.

/// The one that holds a set over several looks.
const HOLDS_A_SET: &str = "gather_at";
const LOOK: &str = "tail.visible_at(";
const SETS: [&str; 2] = [".sealed()", ".sealed.load"];

/// The functions of `source` at the top level or in an `impl`, by name, each
/// with its text less its comments.
fn functions(source: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in source.lines() {
        let code = line.trim_start();
        if code.starts_with("//") {
            continue;
        }
        let deep = line.len() - code.len();
        let head = code.strip_prefix("pub ").or_else(|| code.strip_prefix("pub(crate) ")).unwrap_or(code);
        if let Some(rest) = head.strip_prefix("fn ").filter(|_| deep <= 4) {
            let name = rest.split(|c: char| !c.is_alphanumeric() && c != '_').next().unwrap_or_default();
            out.push((name.to_string(), String::new()));
        }
        if let Some((_, text)) = out.last_mut() {
            text.push_str(code);
            text.push('\n');
        }
    }
    out
}

/// Every function of `source` that looks a key up in the tail with a sealed set
/// loaded before, and how many look one up at all.
fn out_of_order(source: &str) -> (Vec<String>, usize) {
    let (mut wrong, mut looks) = (Vec::new(), 0);
    for (name, text) in functions(source) {
        let set = SETS.iter().filter_map(|s| text.find(s)).min();
        if let Some(look) = text.find(LOOK) {
            looks += 1;
            let after = &text[look..];
            let compared = after.contains("ptr_eq(&sealed, &self.sealed())");
            if set.is_some_and(|set| set < look) && !(name == HOLDS_A_SET && compared) {
                wrong.push(name.clone());
            }
        }
        // It is handed a set and asks the tail beside it: under the log's
        // latch, which a seal takes.
        if let (Some(call), true) = (text.find(" version_at(&"), name != "version_at") {
            let latch = text.find("log_mut()");
            if !latch.is_some_and(|latch| latch < call && set.is_none_or(|set| latch < set)) {
                wrong.push(name);
            }
        }
    }
    (wrong, looks)
}

#[test]
fn no_reader_loads_the_sealed_set_before_it_asks_the_tail() {
    let (wrong, looks) = out_of_order(include_str!("../src/lib.rs"));
    assert!(looks >= 5, "the scan found {looks} functions that ask the tail for a key: it reads the source no more");
    assert!(wrong.is_empty(), "a sealed set is loaded before the tail is asked, in {wrong:?}");
}

#[test]
fn the_scan_tells_the_wrong_order_from_the_right() {
    let right = "    fn a(&self) {\n let v = self.inner.tail.visible_at(k, ts);\n let s = self.sealed();\n    }\n";
    assert_eq!(out_of_order(right), (Vec::new(), 1));
    for set in ["self.sealed()", "self.inner.sealed.load_full()"] {
        let wrong = format!(
            "    pub fn b(&self) {{\n let s = {set};\n for k in keys {{ self.inner.tail.visible_at(k, ts); }}\n    }}\n"
        );
        assert_eq!(out_of_order(&wrong), (vec!["b".to_string()], 1));
    }
    let bare =
        "    fn c(&self) {\n let s = self.sealed();\n .filter(|k| version_at(&self.inner.tail, &s, k, ts))\n    }\n";
    assert_eq!(out_of_order(bare), (vec!["c".to_string()], 0));
}
