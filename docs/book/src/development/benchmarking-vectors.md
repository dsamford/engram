# Vector search measurements

Two tools measure the vector index in their own process, with no server. `vecrecall`
measures how good and how fast the index is. `encrecall` measures what the index keeps when
an application encrypts its vectors before sending them, and what an observer of those
vectors can recover.

## `vecrecall`: recall, latency, build time and memory

```sh
vecrecall --dataset synthetic:100000:1024:7 --queries 200 --k 10,100 \
    --rig RIG --thread-cap 1 --cache-mb 0 --json vr.json
```

It measures two arms at every `k`: the approximate one (the HNSW index), and the exact one
(every vector scored). It reports:

- **recall@k** against a truth it computes itself, outside the engine, with ties going to the
  smaller id;
- **latency**, the p50 and p99;
- **build time**, taken from the first query and timed apart;
- **memory**, in bytes held for each vector;
- **the arm the engine reported** for each query, so a silent change of arm shows.

The exact arm must reach recall 1.0, and the approximate arm at least `--min-recall`.
Otherwise the run fails.

| option | meaning |
|---|---|
| `--dataset synthetic:<n>:<dim>:<seed>` | uniform random vectors, the hardest case: in high dimension every point is about equally far from every other |
| `--dataset lowrank:<n>:<dim>:<seed>:<rank>` | a stand-in for embeddings, whose neighbourhoods lie in a few dozen dimensions |
| `--dataset jsonl:<path>` | your own, one `{"id": ..., "embedding": [...]}` a line; the last `--queries` lines are the queries |
| `--min-recall` | 0.95 by default |
| `--exact-max N` | the population below which the engine scans instead of using the index; 0 by default |
| `--index-options MAP` | added to the index's DDL as `OPTIONS MAP`, for example ``{indexConfig: {`vector.quantization.type`: 'binary'}}`` |
| `--build-threads N` | build the index across N workers; queries stay on one. `--thread-cap` must equal it |
| `--filtered S,S,...` | also measure filtered queries at each selectivity, once with a filter unrelated to the vectors and once with one that follows them |
| `--truth-out OUT` | write the truth, to check it |

The document records the DDL that ran and the configuration the index applied. Over sign
bits (`'binary'`) the full scan is not exact either, so it is held to `--min-recall` too.

Measure your own embeddings with `jsonl` before you choose an index configuration. The
generated sets are easier or harder than real ones.

## `encrecall`: vectors encrypted before they arrive

```sh
encrecall --dataset lowrank:20000:384:7:32 --queries 200 --k 10 \
    --betas 0,0.25,0.5,1,2,4,8 --known-pairs 16,64,256 --json er.json
encrecall --dataset jsonl:embeddings.jsonl --queries 200 --k 10 \
    --betas 0,0.25,0.5,1,2,4,8 --known-pairs 64,256,1024,4096 --json er.json
```

The scheme it models, and what its results mean for an application, are on
[Vectors the application encrypts](../using/encryption-vectors.md). This section is about the
tool.

### The scheme it models

A key moves a vector's components, scales the vector by a secret factor, and adds noise from
a ball whose radius is the scale times `β / 4`. Every vector is first normalised to unit
length, so `β` is in units where distances run from 0 to 2.

| option | meaning | default |
|---|---|---|
| `--betas` | the noise levels | `0,0.25,0.5,1,2,4` |
| `--keys` | how a key moves components: `permutation` reorders them, `rotation` applies a dense random orthogonal matrix, `scale` moves nothing | `permutation,rotation` |
| `--key-seed` | the seed of the keys and noise | 1 |
| `--known-pairs` | how many plaintext pairs an attacker holds | those of `16,64,256` below the corpus's size |

The coins are seeded, so a run repeats. It is a model, not an implementation to encrypt with.
The forms of key share their seeds: under a permutation and under a rotation the vectors are
the same, noise included, turned by different maps. A difference between the two is
therefore the key's alone.

### What it reports

Each recall is a mean recall@k against the exact top k by cosine over the plaintext.

| column | what is measured |
|---|---|
| `cosine_ann`, `cosine_exact`, `euclidean_exact` | the index, the full cosine scan and the full euclidean scan of the ciphertexts, with queries under the corpus's own key |
| `index` | the index against the full scan of the same ciphertexts: its own loss |
| `other_key` | queries under another key, beside chance (k/n) and an unrelated query |
| `by_comp`, `by_eig`, `by_nn` | the same misrouted queries, after an observer has tried to map one key's vectors onto the other's |
| `placed`, `carried` | how much of the keys' true map that observer found: the share of components it rebuilds (within cosine 0.9), and the mean cosine of the vectors it carries |
| `ref_eig`, `ref_nn` | an observer of one key's vectors who holds embeddings of its own from the same model: the mean cosine of each stored vector it maps back to its plaintext |
| `recovered` | the known-plaintext attack: a linear fit from the first p pairs, scored on up to 500 more rows |
| `starts`, `ref_starts` | how many starts a refinement searched |

The four recalls are also measured over the plaintext, as the baseline.

### The observers

The corpus's first half under one key and its second half under another stand for two
tenants' stored vectors. An observer reads both and holds no plaintext.

- **The component observer** (`by_comp`) matches each component's variance and covariances
  between the two sets.
- **The eigenvector observer** pairs the two sets' covariance eigenvectors, largest first, and
  reads each pair's sign from the mean or the third moment along it (`by_eig`).
- **Its refinement** (`by_nn`) works in each set's 256 axes of largest variance. It pairs the
  vectors that are each other's nearest under the current map, takes the rotation that best
  carries those pairs onto each other as the next map, and repeats until the pairs stop
  changing, 30 passes at most. Each pair is weighted by its margin: how far its score stands
  above the tenth best score of either of its vectors against the other set.

Where the sign of one of the 8 largest axes is unclear (within 3 standard errors), the
refinement starts from each choice of those signs, for at most the 4 least clear: up to 16
starts. Every start makes 4 passes. The half that pair the most go on to 8, the best half of
those to 16, and so on. The map that ends with the most pairs is kept.

**That search can miss.** A start that would have lined up only after it was dropped is lost,
and the figure can then be below what running every start to the end finds. In a trial on 145
seeded corpora of articles, 13 searches ended with fewer than 0.96 of the pairs the full
search ends with, the fewest 0.30 of them. A search of one start is never cut.

Each observer is one attack. Its figure is what such an observer recovers at least, never a
bound on what a better one could.

### The verdict lines

**Does cosine keep the order?** The first line says whether the full cosine scan is within
0.01 of the euclidean scan at every `β`. If it were not, the index would need a euclidean
metric.

**Was the observer strong enough?** With both a permutation and a rotation measured, the next
lines are the eigenvector observer's control. A permutation is known to fall to the component
observer, so an observer that cannot recover it proves nothing about the rotation.

- Figures are counted above the *floor*: the best of chance, an unrelated query and the
  misrouted queries before any observer.
- The control passes at a `β` when `by_nn` finds, under the permutation, at least 0.8 of what
  the key's own queries find above the floor.
- Where the key's own queries find less than five times the floor there is nothing to
  recover, and that `β` shows nothing either way.
- Where the control does not pass, a low figure against the rotation shows nothing about a
  stronger observer.
- A figure at the bar against the rotation is a recovery, a leak, whether the control passed
  or not, and the line says so.
- The two forms give the observer the same vectors, so it finds the same under both, to
  rounding, and its search drops the same starts. The control cannot pass for one form and
  miss for the other.
- A passing control does not show that the search lost nothing.

In the document each form of key has an entry under `keys`, with `by_components`,
`by_eigenvectors`, `by_neighbours`, `by_reference` and `starts`. The control is under
`control`, with `floor`, `recoverable`, `rotated`, `rotated_own` and `rotation_recovered`.

### Which data to run it on

`lowrank` cannot exercise the eigenvector observer. Its factors are symmetric about zero, so no
axis has a mean or third moment to read a sign from, and it holds no documents, so no vector
of one half lies nearer one of the other than its neighbours do. The observer fails its
control there. It also fails on real embeddings of tenants that share no document or hold
fewer vectors than components. On the Wikipedia embeddings the encryption page quotes,
regrouped so that the two tenants hold paragraphs of different articles, it recovered the
permutation at no `β`, and on 2,000 of them, 1,000 to a tenant, at no `β` either, its
refinements there searching 4 to 16 starts, each measured with every pair it matched weighted
alike.

Run a file of your own embeddings, as many as a tenant holds.

### Cost

A rotation of `d` components costs `d²` for each vector to apply and `d³` to draw. The
eigenvector observer costs `n·d²` for each set, and each refining pass `n²` products over 256
components, shared among the machine's threads. A run over 20,000 1,024-component embeddings
takes over an hour: 67 minutes on a 32-thread machine shared with other work.

A refinement whose signs were all clear makes one start of at most 30 passes. The stand-in's
searches 16 starts, and where they do not settle makes up to 156 passes, where running every
start to the end would make 480.

Nothing is timed, so no rig is declared. A run exits 1 when a query was answered by another
arm than the one asked, or an index did not hold every vector. A refused command line exits 2.

## In the source

| What | Where |
|---|---|
| `vecrecall` and its options | [`crates/engram-bench/src/bin/vecrecall.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/vecrecall.rs) |
| `encrecall` and its options | [`crates/engram-bench/src/bin/encrecall.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/encrecall.rs) |
| the scheme's model, the observers and the control, `REFINE_PASSES`, `SIGN_SEARCH`, `CONTROL_SHARE` | [`crates/engram-bench/src/dcpe.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/dcpe.rs) |
| the tests of each | [`crates/engram-bench/tests/vecrecall_measures_what_it_claims.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/tests/vecrecall_measures_what_it_claims.rs), [`crates/engram-bench/tests/an_encrypted_embedding_finds_its_neighbours_only_under_its_own_key.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/tests/an_encrypted_embedding_finds_its_neighbours_only_under_its_own_key.rs) |
