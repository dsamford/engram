# Embedding providers

`ai.text.embed` and `ai.text.embedBatch` turn text into vectors by calling a model server, a **provider**, that you name
when you start Engram. Without a provider those calls are refused. The engine itself never uses the network: only the
server does, for these calls.

```mermaid
sequenceDiagram
    participant C as Client
    participant E as engram-server
    participant P as Provider
    C->>E: ai.text.embed(text, 'embed-main', ...)
    E->>E: check space, rate, circuit
    E->>P: POST /embeddings
    P-->>E: vectors
    E-->>C: result
```

## Connect one

```sh
engram-server 127.0.0.1:7687 --data-dir /var/lib/engram/data \
  --embed-provider 'name=embed-main,url=https://embed.internal:8443/v1,space=bge-m3@1,model=BAAI/bge-m3,ca=/certs/ca.pem,bearer=/secrets/embed-key'
```

Repeat the flag for more providers. How to call them is in [Cypher procedures](../reference/procedures.md).

| Key | Default | Meaning |
|---|---|---|
| `name` | Required | What a statement calls it by |
| `url` | Required | The base address. Requests go to `<url>/embeddings` |
| `space` | Required | The embedding space it serves, such as `bge-m3@1` |
| `model` | Required | The model name sent in each request |
| `ca` | — | The certificate authority that an `https` address is verified against |
| `key`, `secret` or `bearer` | — | The credential's file: one at most. Only a provider on loopback may have none |
| `label` | — | Required with `secret` |
| `timeout-ms` | 10000 | The time one request may take |
| `batch` | 64 | The most texts in one request |
| `inflight` | 8 | The most requests at once |
| `rate` | 500 | The most texts a second |

A provider that cannot be used as written refuses the start.

## The protocol

Engram speaks the OpenAI embeddings shape, which vLLM and hosted services offer: `POST <url>/embeddings` with
`{model, input: [texts]}`, answered by `{data: [{embedding, index}]}`.

**The address** must be `https`, verified against `ca`. Plain `http` is accepted only to a loopback address, so a
credential never crosses a network in the clear.

**The credential** is a file, in one of three forms:

| Key | The file holds | What is sent |
|---|---|---|
| `bearer` | A static API key | The key |
| `key` | A capability key: 32 bytes as 64 hexadecimal digits | A fresh `rpc1.` token for each request |
| `secret`, with `label` | A service secret. The capability key is `HMAC-SHA256(key = secret, message = label)` | The same kind of token |

**The space is checked twice.** The provider refuses a space it does not serve, and the engine refuses an answer in
another space. Vectors of two models are therefore never mixed.

## When the provider fails

A call fails at once, with the reason, in these cases. It does not wait, so your application can fall back to text
search:

- The provider failed five times in a row. It is then not called for 30 seconds, and one trial call decides.
- The `rate` is passed.
- `inflight` requests are already running.

A request that passes `timeout-ms` fails as well.

## Logging

Every call is logged with its caller, the provider, the space, how many texts and a digest of them. The text is never
logged:

```text
[engram-server] embed: principal=alice realm=7 ns=1 conn=12 provider=embed-main space=bge-m3@1 texts=64 digest=3f9c0a1b2d4e5f60
```

A failure adds a line that begins `embed not answered:` or `embed failed:`, with the reason.

## In the source

| What | Where |
|---|---|
| Specification, credentials, circuit, rate | [`crates/engram-server/src/embed.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/embed.rs): `provider_from_spec`, `BREAKER_FAILURES`, `BREAKER_COOL_OFF` |
| The engine's side | [`crates/engram-graph/src/embed.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/embed.rs) |
| Test | [`an_embedding_provider_speaks_the_openai_shape_with_capability_tokens.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/tests/an_embedding_provider_speaks_the_openai_shape_with_capability_tokens.rs) |

## Next

- [Cypher procedures](../reference/procedures.md)
- [Loading data at scale](./bulk-loading.md): storing vectors with their model and version
- [Operations](./operations.md)
