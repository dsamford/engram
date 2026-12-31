# Embedding providers

`ai.text.embed` and `ai.text.embedBatch` turn text into vectors by calling a model server, a **provider**, that you name
when you start Engram. New to this? Start with [Turn text into vectors](./text-to-vectors.md). For a few texts at a time, the [built-in embedder](./operations-built-in-embedder.md) needs no model
server. With neither, those calls are refused. Nothing here uses the network
unless you name a service.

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
engram-server 127.0.0.1:7687 --data-dir /var/lib/engram/data --config /etc/engram/engram.toml \
  --embed-provider 'name=embed-main,url=https://embed.internal:8443/v1,space=bge-m3@1,model=BAAI/bge-m3,ca=/certs/ca.pem,bearer=/secrets/embed-key'
```

Repeat the flag for more providers. How to call them is in [Cypher procedures](../reference/procedures.md).

| Key | Default | Meaning |
|---|---|---|
| `name` | Required | What a statement calls it by |
| `url` | Required | The base address. Requests go to `<url>/embeddings` |
| `space` | Required | The embedding space it serves, such as `bge-m3@1` |
| `model` | Required | The model name sent in each request |
| `ca` | — | The certificates that an `https` address is verified against, in PEM. **Required with `https`**: the system's own are not looked for. A file with many is taken, such as `/etc/ssl/certs/ca-certificates.crt` |
| `key`, `secret` or `bearer` | — | The credential's file: one at most. Only a provider on loopback may have none |
| `label` | — | Required with `secret` |
| `timeout-ms` | 10000 | The time one request may take |
| `batch` | 64 | The most texts in one request, up to 2,048 |
| `inflight` | 8 | The most requests at once |
| `rate` | 500 | The most texts a second |

A provider that cannot be used as written refuses the start. So does a `url` that holds a user or a password: give the
credential by its key.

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

**The space is checked.** The provider refuses a space it does not serve, and the engine refuses an answer in another space. A
vector search is refused where its vector was embedded in another space than the index declares with `engram.space`, and the
message names both.

**The engine cannot tell the model of a vector that is stored, sent as a parameter or computed.** Keep one model to a
property, and store the space beside it if you may change it: `SET n.meaning = v, n.meaningSpace = 'bge-m3@1'`.

**Redirects are not followed.** A provider that answers with one is refused.

**Proxies.** A provider on another machine is reached through the proxy that `HTTPS_PROXY` or `ALL_PROXY` names, if any. The
proxy learns the host and never the texts. One on this machine is always asked directly.

**What is sent, and when.** Within one statement each different text is sent once, as long as the answers fit in 64 MiB. In a
`WHERE`, a text is sent only if the conditions written **before** the call have not decided the row, so write the cheap
conditions first.

## Audited and encrypted properties

A statement that sends an audited property to an embedding provider is on the record. **The record is written after the
statement has run**, so an interrupted statement can have sent text without one. Where the trail refuses the record, the answer is
withheld, but the text has been sent. Configure only a provider you trust with that text, and keep its own log.

Who may decrypt a property can have its clear text sent to the provider you named. The vector then counts as computed from that
property: it can be stored only in the property itself, and nothing is searched or ordered by it.

## When the provider fails

A call fails at once, with the reason, in these cases. It does not wait, so your application can fall back to text
search:

- The provider failed five times in a row in a way that may pass: no answer, a timeout, or a status of 408, 429 or 5xx. It is
  then not called for 30 seconds, and one trial call decides. A wrong key (401) is not counted.
- The `rate` is passed.
- `inflight` requests are already running.

A list longer than `rate` is refused at first, with nothing sent, until the provider has had no other call for as long as the
list takes at that rate. It then goes through whole. Where a provider is asked all the time, send lists no longer than `rate`.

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
