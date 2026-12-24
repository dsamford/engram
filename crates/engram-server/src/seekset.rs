//! The undeclared range indexes a start builds again (ledger L-2709).
//!
//! An index a seek built over a property nobody declared is in memory alone,
//! and a restart forgot it: the first statement that sought it waited for it
//! to be built. `seeks.tsv`, beside the property working set and written and
//! sealed as it is, names those the default graph's statements sought: a
//! label (empty for an index over every node), a property and how many starts
//! in a row no statement sought it. The next start asks its index-build
//! thread for each once it serves. A name alone, it can cost a start a build
//! nobody needs and never a wrong answer, and a build that does not know the
//! file leaves it where it is.

/// The list's file.
pub(crate) const FILE: &str = "seeks.tsv";

/// Its name, as its seal binds it.
pub(crate) const NAME: &[u8] = b"seeks.tsv";

/// The starts in a row with no statement seeking an index after which it is
/// asked for no more.
const UNSOUGHT_STARTS_LET_GO: u32 = 2;

/// An index of the list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Seek {
    pub(crate) label: Option<String>,
    pub(crate) prop: String,
    /// The starts in a row it was asked for and no statement sought it.
    pub(crate) unsought: u32,
}

/// The list as it stands: `sought`, what this process's statements sought and
/// the graph holds, then of `given`, what its start read, those none has
/// sought yet, let go of after [`UNSOUGHT_STARTS_LET_GO`] such starts. A name
/// that holds a tab or a line's end cannot be written, and is left out.
pub(crate) fn list(sought: &[(Option<String>, String)], given: &[Seek]) -> Vec<Seek> {
    let plain = |s: &str| !s.contains(['\t', '\n', '\r']);
    let mut out: Vec<Seek> = sought
        .iter()
        .map(|(label, prop)| Seek { label: label.clone(), prop: prop.clone(), unsought: 0 })
        .collect();
    for g in given {
        let unsought = g.unsought.saturating_add(1);
        if unsought < UNSOUGHT_STARTS_LET_GO && !out.iter().any(|s| s.label == g.label && s.prop == g.prop) {
            out.push(Seek { unsought, ..g.clone() });
        }
    }
    out.retain(|s| plain(&s.prop) && !s.prop.is_empty() && s.label.as_deref().is_none_or(|l| plain(l) && !l.is_empty()));
    out
}

/// The file's text.
pub(crate) fn body(list: &[Seek]) -> String {
    list.iter().map(|s| format!("{}\t{}\t{}\n", s.label.as_deref().unwrap_or(""), s.prop, s.unsought)).collect()
}

/// The list in `text`, [`body`]'s form; any other line is passed over.
pub(crate) fn parse(text: &str) -> Vec<Seek> {
    text.lines()
        .filter_map(|l| {
            let mut f = l.split('\t');
            let (label, prop, unsought) = (f.next()?, f.next()?, f.next()?.parse().ok()?);
            (f.next().is_none() && !prop.is_empty()).then(|| Seek {
                label: (!label.is_empty()).then(|| label.to_string()),
                prop: prop.to_string(),
                unsought,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seek(label: Option<&str>, prop: &str, unsought: u32) -> Seek {
        Seek { label: label.map(str::to_string), prop: prop.to_string(), unsought }
    }

    /// WHAT IS SOUGHT IS LISTED, and what a start was given and nobody has
    /// sought since stays for one start more; the file reads back.
    #[test]
    fn the_list_holds_what_is_sought_and_lets_go_of_what_two_starts_did_not() {
        let given = [seek(Some("A"), "p", 1), seek(Some("B"), "q", 0), seek(Some("C"), "r", 1), seek(None, "s", 0)];
        let sought = [(Some("A".to_string()), "p".to_string()), (Some("D".to_string()), "with\ttab".to_string())];
        let now = list(&sought, &given);
        assert_eq!(now, vec![seek(Some("A"), "p", 0), seek(Some("B"), "q", 1), seek(None, "s", 1)]);
        assert_eq!(parse(&body(&now)), now, "the file did not read back");
        assert!(parse("A\tp\nA\t\t0\nA\tp\tx\nA\tp\t0\t0\n").is_empty(), "a malformed line was taken");
    }
}
