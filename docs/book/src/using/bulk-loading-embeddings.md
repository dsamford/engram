# Backfilling embeddings

How to add an embedding, or any computed property, to rows that already exist, while the
graph serves. The job can be stopped at any moment. When it starts again it continues
where it stopped, every row is written once, and running it again changes nothing.

## The pattern

Once, before the first batch:

```cypher
CREATE CONSTRAINT doc_id IF NOT EXISTS FOR (d:Doc) REQUIRE d.id IS UNIQUE
```

```cypher
CREATE VECTOR INDEX doc_emb IF NOT EXISTS FOR (d:Doc) ON d.emb
```

Then for each batch:

1. Read where the last batch stopped:

   ```cypher
   OPTIONAL MATCH (c:__Backfill {job: $job})
   RETURN coalesce(c.lastKey, 0) AS after
   ```

2. Read the next rows, in key order. If there are none, the job is done:

   ```cypher
   MATCH (d:Doc) WHERE d.id > $after
   RETURN d.id AS id, d.text AS text ORDER BY id LIMIT 500
   ```

3. Embed the texts, **outside any transaction**.
4. In **one transaction**, write the rows and the checkpoint:

   ```cypher
   UNWIND $rows AS r
   MERGE (d:Doc {id: r.id})
   WITH d, r WHERE d.embedHash IS NULL OR d.embedHash <> r.hash
   SET d.emb = r.emb, d.embedHash = r.hash
   ```

   ```cypher
   MERGE (c:__Backfill {job: $job}) SET c.lastKey = $last
   ```

```mermaid
flowchart TD
    A[Read the checkpoint] --> B[Read the next 500 rows]
    B --> C{Any rows?}
    C -- no --> D[Done]
    C -- yes --> E[Embed, outside a transaction]
    E --> F[Write rows and checkpoint in one transaction]
    F --> A
```

## The whole program

`embed` stands for your model. It takes texts and returns one list of numbers for each.

```python
import hashlib
from neo4j import GraphDatabase

JOB, MODEL = "doc-emb", "my-model@1"

def write_batch(tx, rows, last):
    tx.run("""UNWIND $rows AS r
              MERGE (d:Doc {id: r.id})
              WITH d, r WHERE d.embedHash IS NULL OR d.embedHash <> r.hash
              SET d.emb = r.emb, d.embedHash = r.hash""", rows=rows).consume()
    tx.run("MERGE (c:__Backfill {job: $job}) SET c.lastKey = $last", job=JOB, last=last).consume()

with GraphDatabase.driver("bolt://127.0.0.1:7687", auth=("", "")) as driver:
    with driver.session() as session:
        while True:
            after = session.run("""OPTIONAL MATCH (c:__Backfill {job: $job})
                                   RETURN coalesce(c.lastKey, 0) AS after""", job=JOB).single()["after"]
            docs = session.run("""MATCH (d:Doc) WHERE d.id > $after
                                  RETURN d.id AS id, d.text AS text ORDER BY id LIMIT 500""",
                               after=after).data()
            if not docs:
                break
            vectors = embed([d["text"] for d in docs])
            rows = [{"id": d["id"], "emb": v,
                     "hash": hashlib.sha256(f"{MODEL}\0{d['text']}".encode()).hexdigest()}
                    for d, v in zip(docs, vectors)]
            session.execute_write(write_batch, rows, docs[-1]["id"])
```

## Why each part is there

- **The checkpoint commits with its batch.** A transaction is all or nothing, across a
  crash too. So a restart repeats exactly the batch that did not commit. A checkpoint kept
  in a file or in another database can disagree with the graph, and then a batch is
  skipped or written twice.
- **Key order, not `SKIP`.** Rows added or removed meanwhile do not shift the batches.
  Each read goes through every row after the key. On a very large label, see
  [Keep results small](./result-paging.md#keep-results-small) for a cheaper form.
- **`MERGE` under a uniqueness constraint.** A repeated batch writes the same rows, even if
  a second copy of the job runs.
- **The hash.** A row whose text has not changed is not written again. Hash everything the
  embedding depends on, including the model and its version. Then a new model re-embeds
  every row, and an edit re-embeds only its own.
- **Embedding outside the transaction.** A transaction held open during a network call is
  one that loses races.
- **About 500 rows.** Enough to share the cost of a commit and a provider call, and few
  enough to repeat cheaply.

A batch that loses a race fails with `Neo.TransientError.Transaction.Outdated`, and the
driver retries it. Repeating a whole round is safe too.

## The index, and afterwards

The vector index takes in each batch as changes. It is not rebuilt for each one, and you
do not need to do anything between batches. Writing an embedding that is already there
changes nothing.

To keep embeddings current, read what changed from the
[change feed](../reference/procedures-change-feed.md) instead of scanning again. To freeze
a data set, [export it](./datasets.md) as of a point in time.

## In the source

| what | where |
|---|---|
| This pattern, tested | [`crates/engram-graph/tests/an_embedding_backfill_is_exactly_once.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-graph/tests/an_embedding_backfill_is_exactly_once.rs) |
| A commit is whole after a crash | [`crates/engram-store/tests/a_commit_cut_short_by_a_crash_is_not_replayed.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-store/tests/a_commit_cut_short_by_a_crash_is_not_replayed.rs) |
