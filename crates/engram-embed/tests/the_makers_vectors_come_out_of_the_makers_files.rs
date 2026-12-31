//! THE REAL MODELS, where their files are. `ENGRAM_EMBED_MODELS` names a folder
//! that has one folder for each model this crate knows, by its name; and beside
//! each, in `reference/<name>`, what the maker's own library made of a few
//! hundred texts: `texts.jsonl`, `tokens.jsonl` and `vectors.f32`; in
//! `reference9/<name>` the same of texts with characters some
//! word lists have no word for.
//!
//! It is IGNORED, by name, in a run that does not ask for it: the files are not in
//! the tree. A release asks for it (`--ignored`), and then a model, or a set of
//! texts, that is not there FAILS it: nothing passes that did not look.

use engram_embed::known::NAMES;
use engram_embed::{Files, KNOWN, Model, Tokens};

fn lines(path: &std::path::Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .lines()
        .map(|l| serde_json::from_str(l).expect("a line of JSON"))
        .collect()
}

#[test]
#[ignore = "wants the models' files: ENGRAM_EMBED_MODELS names their folder; a release runs it with --ignored"]
fn each_known_model_gives_the_makers_words_and_vectors() {
    let at = std::env::var_os("ENGRAM_EMBED_MODELS").map(std::path::PathBuf::from).expect("ENGRAM_EMBED_MODELS names the folder of the models");
    for k in &KNOWN {
        let dir = at.join(k.name);
        let read = |name: &str| std::fs::read(dir.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
        let files = Files {
            config: read(NAMES[0]),
            words: read(NAMES[1]),
            weights: read(NAMES[2]),
            pooling: None,
        };
        let model = Model::of(Some(k), files, None).unwrap_or_else(|e| panic!("{}: {e}", k.name));
        // A few hundred texts, and those with bytes a word list has no word for.
        for set in ["reference", "reference9"] {
            let reference = at.join(set).join(k.name);
            let (texts, tokens) = (lines(&reference.join("texts.jsonl")), lines(&reference.join("tokens.jsonl")));
            let vectors = std::fs::read(reference.join("vectors.f32")).expect("the vectors");
            assert!(texts.len() >= 60 && texts.len() == tokens.len(), "{}: {} texts", k.name, texts.len());
            assert_eq!(vectors.len(), texts.len() * model.length() * 4);
            let (mut furthest, mut least) = (0.0f32, 1.0f32);
            for (i, (text, due)) in texts.iter().zip(&tokens).enumerate() {
                let id = text["id"].as_str().expect("an id");
                assert_eq!(due["id"], text["id"]);
                let due: Vec<u32> = due["ids"].as_array().expect("numbers").iter().map(|n| n.as_u64().expect("a number") as u32).collect();
                let Tokens::All(is) = model.tokens(text["text"].as_str().expect("a text"), usize::MAX) else {
                    panic!("{}: {id} is too long", k.name)
                };
                assert_eq!(is, due, "{}: {id} is cut into other words", k.name);
                // The maker's library saw at most 512, the last of them the end's mark.
                let seen: Vec<u32> = if is.len() > 512 { is[..511].iter().chain(is.last()).copied().collect() } else { is };
                let v = model.vector(&seen, &|| false).expect("nobody stops it");
                let due: Vec<f32> = vectors[i * v.len() * 4..][..v.len() * 4]
                    .chunks_exact(4)
                    .map(|b| f32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                    .collect();
                let far = v.iter().zip(&due).map(|(a, b)| (a - b).abs()).fold(0.0, f32::max);
                let near: f32 = v.iter().zip(&due).map(|(a, b)| a * b).sum();
                assert!(far <= engram_embed::model::MOST_APART && near >= 0.99999, "{}: {id} is {far} away, its cosine {near}", k.name);
                (furthest, least) = (furthest.max(far), least.min(near));
            }
            println!("ASKED: {}: {set}: {} texts, the furthest {furthest} away, the least cosine {least}", k.name, texts.len());
        }
    }
}
