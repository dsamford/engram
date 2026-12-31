# The built-in embedder

Engram can answer `ai.text.embed` itself, with a small model in its own process. No other service is needed, and no text
leaves the process. It is for **occasional use**: the question of a search, or a few texts at a time. To load many texts,
use an [embedding provider](./operations-embedding-providers.md). [Turn text into vectors](./text-to-vectors.md) compares them.

It is off until you name a folder that holds a model. Engram never downloads one.

## Set it up

1. List the models Engram knows, with the address, length and SHA-256 of each file:

   ```sh
   engram-server embed-model show
   ```

2. Download the three files of **one** model into a folder, and check it:

   ```sh
   engram-server embed-model check /models/granite-small
   ```

3. Start the server with the folder:

   ```sh
   engram-server --data-dir ./data --config engram.toml --embed-builtin /models/granite-small
   ```

A file that is missing or is not the listed one refuses the start.

| Model | For | Vector | On disk |
|---|---|---|---|
| `granite-embedding-small-english-r2` | texts in English | 384 numbers | 99 MB |
| `granite-embedding-97m-multilingual-r2` | texts in other languages, or in several | 384 numbers | 220 MB |

The small model was tried with this release: five short texts were stored, and a question in other words found the right one each
time. In a program, build with `--release`: without it the model is very slow.

Both are IBM's, under the Apache License 2.0. An earlier build of the embedder was compared with IBM's own library: its vectors
were within 0.0000004 of it over some 300 texts for each of the two models. Each time a model is opened, eight fixed texts are checked again.

In a program that embeds Engram, name the folder when you open the database:

```rust,ignore
let db = Database::open(Options::durable("./data").embed_builtin("./model")?)?;
```

In C, set the option `embed_builtin` with `engram_options_set`.

## Use it

Its name is `builtin`:

```cypher
CREATE VECTOR INDEX notes FOR (n:Note) ON n.meaning
OPTIONS {indexConfig: {`engram.space`: 'granite-small-english-r2@1-dcbfaf2e'}};

MATCH (n:Note) WHERE n.meaning IS NULL
WITH n LIMIT 50
SET n.meaning = ai.text.embed(n.text, 'builtin');

MATCH (n:Note)
SEARCH n IN (VECTOR INDEX notes FOR ai.text.embed($question, 'builtin') LIMIT 10)
RETURN n.text;
```

`embed-model show` prints each model's space. Each model has its own, so if you change the model, embed everything again.

## Limits

| Limit | Value |
|---|---|
| one text | 512 of the model's words (tokens), and 64 KiB |
| one call | 64 texts and 2,048 tokens |
| at work at once | one text in the whole process |
| statements that may use it at once | half of `--workers`, and at least one |
| wait for the first turn | 5 seconds |

Past a limit the call is refused, and the message names `--embed-provider`.

**A statement holds a worker while it computes or waits.** Statements take turns text by text, so two that embed many rows
share the time. On a server with one worker, other statements wait, unless a
[standby worker](../reference/cli-resources.md) takes them.

**The model leaves memory** after ten minutes without a call, or when memory is short. The next call reads it again. If
there is no room, that call is refused and can be made again a little later.

## A model of your own

`--embed-builtin-own DIR` takes a model of the ModernBERT architecture. The folder needs `config.json`, `tokenizer.json`,
`model.safetensors` and `1_Pooling/config.json`. `engram-server embed-model check-own DIR` says whether it can be used.

- `--embed-builtin-length N` cuts each vector to its first `N` numbers, where the model's `config.json` allows that.
- A folder that asks for something Engram does not compute, such as another layer after the pooling, refuses the start.
- Some models want a fixed text before each input. Engram does not add it, and says so at the start. Write it into your
  texts yourself.

In Rust use `Options::embed_builtin_own(dir, length)`, and in C the options `embed_builtin_own` and `embed_builtin_length`.

## In the source

| What | Where |
|---|---|
| Turns, limits and memory | [`crates/engram-server/src/built_in.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/built_in.rs): `MOST_TEXTS`, `LONGEST`, `MOST_TOKENS`, `UNUSED` |
| The computation, and the known models | [`crates/engram-embed`](https://github.com/dsamford/engram/blob/main/crates/engram-embed/src/lib.rs), [`known.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-embed/src/known.rs) |
| Tests | [`the_built_in_embedder_is_off_until_a_folder_is_named.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/the_built_in_embedder_is_off_until_a_folder_is_named.rs), [`a_text_is_embedded_stored_indexed_and_found_with_nothing_beside_the_database.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/tests/a_text_is_embedded_stored_indexed_and_found_with_nothing_beside_the_database.rs) |
