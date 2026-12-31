//! Search a program's own notes by meaning, with an embedding function of its
//! own: no server, and no network.
//!
//! The function here is a toy that counts a few words, so that the example
//! runs anywhere. Yours calls a model.

use engram::{Database, EmbedError, Error, Options};

/// What the toy knows the meaning of: a coordinate for each group of words.
const MEANINGS: [&[&str]; 3] = [
    &["boat", "harbour", "sail"],
    &["bread", "oven", "flour"],
    &["piano", "song", "tune"],
];

/// One vector for each text, all of one length.
fn embed(texts: &[String]) -> Result<Vec<Vec<f32>>, EmbedError> {
    let vector = |text: &String| {
        let text = text.to_lowercase();
        let count = |words: &&[&str]| words.iter().filter(|w| text.contains(**w)).count() as f32;
        // Never all zeros: such a vector is near nothing.
        MEANINGS.iter().map(|words| 0.1 + count(words)).collect()
    };
    Ok(texts.iter().map(vector).collect())
}

/// Opens a database in memory that is given the embedder above, and searches with it.
pub fn main() -> Result<(), Error> {
    let options = Options::in_memory().embedder_fn("toy", "toy@1", embed)?;
    let db = Database::open(options)?;
    let mut session = db.session()?;

    session.run("CREATE VECTOR INDEX notes FOR (n:Note) ON n.meaning", ())?;
    session.run(
        "UNWIND ['We set sail from the harbour at dawn', \
                 'The flour goes in before the oven is hot', \
                 'A tune she played on the old piano'] AS text \
         CREATE (n:Note {text: text}) \
         SET n.meaning = ai.text.embed(text, 'toy')",
        (),
    )?;

    let nearest = session
        .run(
            "MATCH (n:Note) \
             SEARCH n IN (VECTOR INDEX notes FOR ai.text.embed($question, 'toy') LIMIT 1) \
             RETURN n.text",
            [("question", "who can bake bread?")],
        )?
        .single();
    let found = nearest.as_ref().and_then(|text| text.as_str()).unwrap_or("nothing");
    println!("{found}");
    assert_eq!(found, "The flour goes in before the oven is hot");

    db.close()?;
    Ok(())
}
