# Vectors the application encrypts

[Column encryption](./encryption-columns.md) cannot cover an embedding that a vector
index searches, because no index is declared over an encrypted property. If an embedding
must stay unreadable to whoever can read the database, the application can encrypt it
before sending it, with a scheme that roughly keeps distances. This page says how that
works with Engram, what recall it costs, and what it still leaks.

> **This hides less than encryption usually does.** Whoever reads the stored vectors still
> learns which are near which. Whoever also holds embeddings of the same documents, or
> learns some of your plaintexts, can recover much more. Read
> [What it leaks](#what-it-leaks) before you rely on it. Keep access control and
> encryption at rest as the main protection.

## How it works

1. The application holds a key of its own for each tenant or partition. Engram never
   sees it.
2. It encrypts each embedding with a distance-preserving scheme and stores the result as
   an ordinary list of numbers.
3. A [vector index](../architecture/indexes-vector.md#how-a-search-is-answered) is built over the stored
   vectors as given.
4. To search, the application encrypts the query vector under the same key. Engram returns
   the nearest stored vectors.

To Engram such a vector is a list of numbers like any other. It is stored, and sealed at
rest, with the rest of its record. Nothing in Engram changes to search it:

```cypher
CREATE VECTOR INDEX passages IF NOT EXISTS FOR (p:Passage) ON (p.embedding)
OPTIONS {indexConfig: {`vector.dimensions`: 3, `vector.similarity_function`: 'cosine'}}
```

```cypher
CREATE (:Passage {id: 1, embedding: [0.91, -1.32, 0.44], nonce: 'a value drawn for this vector'})
```

```cypher
CALL db.index.vector.queryNodes('passages', 10, [0.88, -1.29, 0.47]) YIELD node, score
RETURN node.id, score
```

The scheme measured below is **scale-and-perturb**, an approximate
distance-comparison-preserving encryption. It multiplies each vector by a secret scale and
moves it by noise drawn at random from a ball whose radius is the scale times β / 4, where
β is the scheme's setting. For unit-length embeddings, whose distances from each other run
from 0 to 2, β is on the same scale. The key measured also turns every vector by a secret
**rotation** drawn from it, an orthogonal matrix that mixes each component into every
other. Engram ships no implementation of the scheme to encrypt with.

### Rules for the application

- **Use a rotating key**, not one that only scales or reorders the components.
- **Use one key per tenant.** Documents an attacker can write should never share a key with
  other people's.
- **Give every stored vector a noise value of its own**: drawn at random each time it is
  encrypted, or derived from the passage's identity together with its version. Never derive
  it from a whole document's identity, which every passage and every edit share.
- **Keep each tenant's vectors where only its own logins read them**, and keep the files
  sealed at rest under keys held apart from the disk.

## What it costs in recall

The noise moves every vector, so the nearest ciphertexts are not always those of the nearest
plaintexts. `encrecall` (see
[Benchmarking](../development/benchmarking-vectors.md#encrecall-vectors-encrypted-before-they-arrive))
measures how many are, on a file of real embeddings or on its own stand-in for them.

On 20,000 public embeddings of English Wikipedia's paragraphs by the BGE-M3 model, 1,024
components each
([`Upstash/wikipedia-2024-06-bge-m3`](https://huggingface.co/datasets/Upstash/wikipedia-2024-06-bge-m3),
Apache-2.0), with 200 more paragraphs each asking for its 10 nearest, a key that scales and
rotates found this share of the true nearest plaintexts:

| β | the vector index | every vector scored by cosine | every vector scored by distance | a query under another key |
|---|---|---|---|---|
| plaintext | 1.00 | 1.00 | 1.00 | |
| 0 | 1.00 | 1.00 | 1.00 | 0.00 |
| 0.25 | 0.98 | 0.98 | 0.98 | 0.00 |
| 0.5 | 0.96 | 0.96 | 0.95 | 0.00 |
| 1 | 0.91 | 0.91 | 0.91 | 0.00 |
| 2 | 0.82 | 0.82 | 0.81 | 0.00 |
| 4 | 0.58 | 0.58 | 0.57 | 0.00 |
| 8 | 0.10 | 0.10 | 0.09 | 0.00 |

- **The index loses almost nothing the scheme does not.** Its answers agreed with scoring
  every vector on at least 1,999 of every 2,000 at every β up to 4, and on 0.93 of them at
  β = 8.
- **Cosine keeps what distance keeps.** The scheme's guarantee is stated in distance, and the
  vector index's approximate search measures cosine. Over these ciphertexts cosine found at
  least as many true neighbours as distance did at every β, so an index with the default
  cosine similarity serves them.
- **How much noise a corpus bears depends on how close its neighbours are.** On `encrecall`'s
  stand-in, 20,000 vectors of 384 components whose neighbourhoods lie in 32 dimensions, the
  same kind of key kept 0.84 of the true neighbours at β = 1, 0.67 at β = 2 and 0.33 at
  β = 4, where these embeddings kept 0.91, 0.82 and 0.58.

Measure your own vectors with `encrecall --dataset jsonl:…` before choosing β.

## What it leaks

Except for a misrouted query, every leak below needs someone who **reads the stored
vectors**: the running server, a login that may read them, or whoever holds both the files
and the keys. **Keeping that reader out is access control's job, not the key's.** Engram
binds each session to one tenant's realm, so a login reads two tenants' vectors only where
the application keeps both in one realm.

| who | what they learn |
|---|---|
| a reader of one tenant's vectors | [approximate geometry](#approximate-geometry-within-one-key) |
| a query sent to the wrong tenant | [nothing](#a-misrouted-query-finds-nothing) |
| a reader of two tenants' vectors | [the order of the components](#two-tenants-a-key-that-reorders), if the key only reorders them |
| a reader of two tenants' vectors of the same documents | [the rotation](#two-tenants-the-same-documents) |
| a reader who holds embeddings of the same documents | [most of the plaintexts](#embeddings-of-the-same-documents) |
| a reader who knows some plaintexts | [nearly every vector under that key](#some-known-plaintexts) |
| a reader, where two vectors share their noise | [the exact distance between the two](#two-vectors-that-share-their-noise) |
| the holder of the key | every vector exactly: the noise is derived from the key and a value stored beside the ciphertext |

### Approximate geometry, within one key

Whoever can read the stored vectors sees which lie near which: neighbours, clusters,
near-duplicates. That is what the index answers from, and what the scheme exists to keep. A
larger β keeps less of it, and the index finds less. At rest the vectors and the index's
files are sealed like every other value.

### A misrouted query finds nothing

A query encrypted under another tenant's key and asked of the wrong vectors found, over all
200 queries, at most one of their 2,000 true neighbours at any β: what an answer drawn at
random finds. That stops an accident, not someone who reads the stored vectors.

The secret rotation is what separates the keys. It changes no distance and no cosine within
one key. Scale alone does not separate them: cosine ignores scale, and between unit vectors
so does the order of distances. Under two keys that differ only in their scale, a misrouted
query found every one of its true neighbours at β = 0, and at β = 1 as many as its own key
found (0.92, where its own key found 0.91).

### Two tenants, a key that reorders

A key that reorders the components, rather than rotating them, leaves how widely each one
varies, and how it varies with each of the others, as they were. Two tenants whose embeddings
come from one model share those statistics. Matching them between the two sets of stored
vectors restores the order with no plaintext at all.

On the Wikipedia embeddings, with half of them under each of two such keys, one simple match
of that kind put all 1,024 components back in place at every β up to 2, whether or not the
two halves held paragraphs of the same articles. The misrouted query, reordered by it, then
found as many of its neighbours as its own key found, to within one in a hundred. The two
tenants' vectors could be compared as if they were under one key, for example to find a
document both of them stored.

Under a rotation the same match placed no component, and the queries it reordered found at
most 5 of their 2,000 true neighbours. That is why the key rotates.

### Two tenants, the same documents

A rotation still carries the directions the vectors vary most in along with them. An observer
can pair those directions across the two tenants' vectors, largest first, read each one's
sign from the mean or the skew along it, and refine the pairing by matching vectors of the
two sets that lie nearest each other under it. Where the two tenants hold passages of the
same documents, that lines the rotation up again, with no plaintext.

On the Wikipedia embeddings, whose two halves held paragraphs of the same articles, the
misrouted query mapped by that observer found:

| β | the observer | the query's own key |
|---|---|---|
| 0 | 0.84 | 1.00 |
| 1 | 0.81 | 0.91 |
| 2 | 0.75 | 0.82 |
| 4 | 0.05 | 0.58 |

- Its map rebuilds no single component, since it is right only along the 256 directions the
  vectors vary most in. Yet it takes the other tenant's vectors to a cosine of 0.80 with where
  the two keys' own map takes them at β = 0.
- Against keys that reorder the components, the same observer found exactly as much at every
  β, at least 0.8 of what those keys' own queries found up to β = 2. That is the bar it is
  held to before its figures under the rotation count as what the rotation keeps from it.
- **The β = 4 figure is no evidence that the rotation holds** against a stronger observer.
  There it lined up neither kind of key, the reordering included. More noise costs recall, and
  nothing measured shows that it keeps this reader out.
- Where the two halves shared no article, or each tenant held 1,000 paragraphs, fewer than the
  embeddings' 1,024 components, it lined up neither kind of key at any β, finding at most 3
  and 10 of a hundred misrouted neighbours. There it is the weaker attack, and that is no
  evidence that a rotation holds against a stronger one.

These figures, and the next section's, come from the observer with every pair it matched
weighted alike. `encrecall`'s observer weights each pair by how far it stands above the other
vectors its two lie nearest, which on seeded test corpora lined it up more often. So these
figures are what such a reader recovers **at least**.

### Embeddings of the same documents

Where the model is public the observer needs no second tenant: embeddings of its own, in the
clear, serve in its place. Given one half's stored vectors and its own embeddings of the
other half's paragraphs, which come from the same articles, its map took the stored vectors
to a cosine of 0.81 with their plaintexts at β = 0 and 0.76 at β = 2, where pairing the
directions without the refinement reached 0.37. With embeddings of other articles'
paragraphs it reached 0.28.

### Some known plaintexts

Someone who knows the plaintext of some stored vectors, such as documents they wrote and
watched being stored, can fit the transformation back from those pairs and apply it to every
other vector. The fit needs to know nothing about the key except that it applies the same
linear transformation to every vector. Scaling and rotating are both linear, so the secret
rotation does not stop it.

On the Wikipedia embeddings, 4,096 known pairs recovered the 500 vectors after them to a
cosine of 1.00 with their plaintexts at β = 0 and 0.98 at β = 1, 256 pairs to 0.89 at β = 0,
and 64 pairs to 0.69. Published attacks reconstruct much of a text from its embedding, so a
vector recovered this way says much of what its text said.

### Two vectors that share their noise

The noise depends on the key and on the value stored beside the ciphertext, not on the
vector. Two vectors encrypted under one key with the same value carry the same noise, and
the difference between their ciphertexts is exactly the scaled, rotated difference between
their plaintexts.

## In the source

| what | where |
|---|---|
| The measurement, its keys and its observers | [`crates/engram-bench/src/bin/encrecall.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/encrecall.rs) |
| Test: neighbours are found only under the vector's own key | [`an_encrypted_embedding_finds_its_neighbours_only_under_its_own_key.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/tests/an_encrypted_embedding_finds_its_neighbours_only_under_its_own_key.rs) |
| Refusing an index over an encrypted property | [`crates/engram-graph/src/columns.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/src/columns.rs) |
