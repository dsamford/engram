# Turn text into vectors

To search by meaning, every text needs a vector, and so does each question. `ai.text.embed(text, name)` makes one inside a
statement. You choose what stands behind `name`:

| | An embedding service | The built-in embedder | A function of yours |
|---|---|---|---|
| **Use it for** | most work: loading many texts, a large model | a search's question, a few texts at a time, no second service | a model your program already runs |
| **Works in** | a server and a program | a server and a program | a program |
| **You bring** | the address of a service that speaks the OpenAI embeddings protocol, such as vLLM | a folder with three files, 99 or 220 MB | the function |
| **Languages** | what the model knows | English, or a model for several languages | what the model knows |
| **The text goes to** | the service | nowhere: it stays in the process | your function |
| **Speed** | the service's | one text at a time, on the CPU | your function's |

Start with a service if you have one or have many texts. Start with the built-in embedder to try things out, or where no text
may leave the machine. You can use several side by side, under different names. If you already have vectors, you need none of
them: [store the vectors](./cypher-support-search.md).

## In a program, with a service

The database runs inside your program. No Engram server is needed. This one is in Rust:

```rust,ignore
use engram::{Database, Error, Options};

fn main() -> Result<(), Error> {
    let service = "name=docs,url=http://127.0.0.1:8000/v1,space=bge-m3@1,model=BAAI/bge-m3";
    let db = Database::open(Options::durable("./notes").embed_provider(service)?)?;
    let mut s = db.session()?;
    s.run("CREATE VECTOR INDEX notes IF NOT EXISTS FOR (n:Note) ON n.meaning", ())?;
    s.run("UNWIND ['The ferry leaves at noon', 'Bread rises in a warm kitchen'] AS text
           MERGE (n:Note {text: text}) SET n.meaning = ai.text.embed(text, 'docs')", ())?;
    let found = s.run("MATCH (n:Note) SEARCH n IN (VECTOR INDEX notes FOR ai.text.embed($q, 'docs') LIMIT 1)
                       RETURN n.text", [("q", "How do I bake a loaf?")])?.single();
    println!("{}", found.as_ref().and_then(|t| t.as_str()).unwrap_or("nothing"));
    db.close()?;
    Ok(())
}
```

```text
Bread rises in a warm kitchen
```

The program expects an embedding service at the address in `url`. `Cargo.toml` needs one dependency:

```text
[dependencies]
engram = { git = "https://github.com/dsamford/engram", tag = "v0.3.2" }
```

- At an open the library prints a few lines of its log to standard error, such as `query parallelism ON`. They are no errors. To
  send them elsewhere, give the options a [log sink](../embedding/rust-api.md#the-log).
- Run it with `cargo run --release`. With the [built-in model](#with-nothing-beside-the-database), a build without `--release` takes
  minutes.
- `space` is a name you choose for the vectors of one model. Change it when you change the model.
- **A hosted service needs `https`, `ca` and a key.** `ca` names the certificates to check it against. Engram does not look
  for the system's own, so name them. On Debian and Ubuntu:

  ```text
  url=https://embed.example/v1,ca=/etc/ssl/certs/ca-certificates.crt,bearer=/secrets/embed-key
  ```

- To give the key from memory and not from a file:

  ```rust,ignore
  use engram::embed::{Provider, ProviderKey};

  let key = std::env::var("EMBED_KEY").expect("EMBED_KEY");
  let options = Options::durable("./notes").provider(Provider::with_key(
      "name=docs,url=https://embed.example/v1,space=bge-m3@1,model=BAAI/bge-m3,ca=/etc/ssl/certs/ca-certificates.crt",
      ProviderKey::bearer(key),
  )?);
  ```

- The service must answer `POST <url>/embeddings` in the OpenAI shape. A service that needs other fields, such as a wanted
  vector length, cannot be told them.
- From C, set the option `embed_provider` to the same text. See the [C API](../embedding/c-api.md).

## On a server, with a service

```sh
engram-server 127.0.0.1:7687 --data-dir ./data --config engram.toml \
  --embed-provider 'name=docs,url=http://127.0.0.1:8000/v1,space=bge-m3@1,model=BAAI/bge-m3'
```

`engram.toml` holds at least one account: [Getting started](../intro/getting-started.md) makes one. Every driver can now run the
statements of the program above. Keys, limits and what happens when the service fails are in
[Embedding providers](./operations-embedding-providers.md).

## With nothing beside the database

Name a folder with a model, and use the name `builtin`:

```rust,ignore
let db = Database::open(Options::durable("./notes").embed_builtin("./granite-small")?)?;
db.session()?.run("MATCH (n:Note) SET n.meaning = ai.text.embed(n.text, 'builtin')", ())?;
```

```sh
engram-server 127.0.0.1:7687 --data-dir ./data --config engram.toml --embed-builtin ./granite-small
```

| Model, by IBM | Languages | Vector | On disk | Licence |
|---|---|---|---|---|
| `granite-embedding-small-english-r2` | English | 384 numbers | 99 MB | Apache 2.0 |
| `granite-embedding-97m-multilingual-r2` | several | 384 numbers | 220 MB | Apache 2.0 |

Engram never downloads a model: `engram-server embed-model show` lists the files to fetch. It computes one text at a time, of
up to 512 tokens. [The built-in embedder](./operations-built-in-embedder.md) has the steps, all limits, and how to use another
model.

## With a function of your own

```rust,ignore
let options = Options::in_memory().embedder_fn("mine", "my-model@1", |texts| {
    // One vector for each text, all of one length.
    Ok(texts.iter().map(|text| my_model(text)).collect())
})?;
```

[`own_embedder.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/examples/own_embedder.rs) is a whole program, and
[`embedder.c`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/examples/c/embedder.c) one in C.

Up to 64 threads may call your function at once, it may not call the database, and a call that hangs can't be ended from outside.
[What your function must know](../embedding/rust-api.md#turning-text-into-vectors) has the rest.

## Coming from 0.3.1

- **A program that embeds Engram** had no way to name an embedder, so `ai.text.embed` was always refused. Move to the 0.3.2 tag
  and add one call to the options.
- **A server with `--embed-provider`** keeps its setting. It now refuses at the start a `url` with a user or password, a `batch`
  over 2,048, and a number that is no whole number. A redirect is no longer followed.
- **A C program** is built again with the new header.

## Rules for all three

- **Embed texts and questions with the same model.** Declare the space on the index, and Engram refuses a search with a vector
  it knows to be from another: ``OPTIONS {indexConfig: {`engram.space`: 'bge-m3@1'}}``.
- **For many texts, use a list.** [`ai.text.embedBatch`](../reference/procedures-search.md#aitextembedbatch) sends them
  together. To fill millions of rows, follow [Backfilling embeddings](./bulk-loading-embeddings.md).
- **A vector is no list.** `vector_dimension_count(v)` gives its length, and `size(v)` is refused.
- **Nothing is embedded by itself.** When a text changes, run the `SET` again.
- With none of the three set up, `ai.text.embed` is refused.

## In the source

| What | Where |
|---|---|
| The library's side | [`crates/engram/src/embed.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/embed.rs) |
| The service's client | [`crates/engram-server/src/embed.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/embed.rs) |
| The built-in model | [`crates/engram-embed`](https://github.com/dsamford/engram/blob/main/crates/engram-embed/src/lib.rs) |
| Test, with a service | [`an_embedded_database_asks_an_external_embedding_service.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/tests/an_embedded_database_asks_an_external_embedding_service.rs) |

## Next

- [Search in Cypher](./cypher-support-search.md)
- [Search indexes](./schema-search-indexes.md)
