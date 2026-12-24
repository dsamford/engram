//! The trigram index's case fold and the query side's agree on every Unicode
//! scalar value (ledger L-1907).
//!
//! `engram-store` sits below `engram-cypher` in the crate graph, so the
//! index's fold (`engram_store::trigram::fold_scalar`) and the regex
//! prefilter's (`engram_cypher::regex::prefilter::fold_scalar`) are two
//! copies. Where they disagree on a character, a query asks for trigrams the
//! index never stored, and a match is narrowed away without a word. This
//! crate sees both, so the agreement is held here, over every scalar value:
//! the Basic Multilingual Plane and the planes above it.

/// THE TWO FOLDS AGREE ON EVERY CHARACTER.
#[test]
fn the_index_and_the_query_fold_every_scalar_value_alike() {
    let mut differ = Vec::new();
    let mut seen = 0u32;
    for u in 0u32..=0x10_FFFF {
        let Some(c) = char::from_u32(u) else {
            continue;
        };
        seen += 1;
        let (index, query) = (engram_store::trigram::fold_scalar(c), engram_cypher::regex::prefilter::fold_scalar(c));
        if index != query {
            differ.push((format!("U+{u:04X}"), index, query));
        }
    }
    assert_eq!(seen, 0x11_0000 - 0x800, "every scalar value, the surrogates excepted");
    assert!(
        differ.is_empty(),
        "{} scalar values fold differently, index against query; the first: {:?}",
        differ.len(),
        &differ[..differ.len().min(8)]
    );
}
