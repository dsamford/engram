# Three engines at SF3 and SF10

> **Engram's figures are from a build made shortly before 0.3.0**, build 1107. What changed after it is listed in the
> [release notes](../release-notes.md#changed-after-the-benchmark). These figures do not include those changes.

Engram beside Neo4j and PostgreSQL on four LDBC-derived benchmark families, and on a stress test with up to 64 clients. The
harness in `crates/engram-bench` writes one result document for each engine and pass, and every time here comes from one.

> These are **not official LDBC benchmark results**. The workloads are derived from LDBC's published query texts and data
> generators, and were run with this project's own harness, parameters and rules, without an audit.
>
> This is not an LDBC Benchmark. This is not an implementation of an LDBC Benchmark. These are not LDBC Benchmark Results.
> See [Fair use and attribution](#fair-use-and-attribution).

## The standing

| family | size | answered (Engram / Neo4j / PostgreSQL) | Engram faster than Neo4j | Engram faster than PostgreSQL |
|---|---|---|---|---|
| LSQB | SF3 | 9 / 9 / 9 of 9 | 9 of 9 (typically 57.0×) | 9 of 9 (typically 7.3×) |
| LSQB | SF10 | 9 / 8 / 9 of 9 | 8 of 8 (typically 40.7×) | 9 of 9 (typically 7.0×) |
| SNB Business Intelligence | SF3 | 28 / 20 / 28 of 28 | 18 of 20 (typically 5.0×) | 14 of 22 (typically 1.6×) |
| SNB Business Intelligence | SF10 | 28 / 17 / 28 of 28 | 16 of 17 (typically 4.7×) | 12 of 22 (typically 1.3×) |
| SNB Interactive | SF3 | 21 / 21 / 21 of 21 | not given | not given |
| SNB Interactive | SF10 | 21 / 21 / 21 of 21 | not given | not given |
| FinBench | SF1 | 12 / 12 / 11 of 12 | 8 of 12 (typically 2.0×) | 8 of 11 (typically 1.8×) |
| FinBench | SF10 | 12 / 12 / 11 of 12 | 7 of 12 (typically 1.3×) | 5 of 11 (typically 0.9×) |

"Typically" is the geometric mean of the other engine's time over Engram's. Above 1×, Engram is faster. The rules are in
[How faster, slower and level are decided](./index.md#how-faster-slower-and-level-are-decided). Two points about this table:

- **SNB Interactive has no count.** IC2, IC3, IC11, IC12 and IS2 have no published figure. The measured build answered them
  by plans that 0.3.0 does not use by default, or that depend on one of those.
- **IC5 and IC9 are marked ⁴.** Engram answers them by a plan that a small change to the query's text can lose.

### Where each engine leads

- **Engram: pattern counting.** At SF3 it is the fastest on all nine LSQB queries, typically
  57 times faster than Neo4j and 7 times faster than PostgreSQL.
- **Engram: most of SNB BI against Neo4j**, at both sizes, and the scans and groupings of BI against PostgreSQL (BI 1, 2, 3, 13
  and 14).
- **PostgreSQL: the heavy BI joins** (BI 8, 9, 11, 12, 15 and 17, and BI 16 at SF10). The gap is widest on BI 8: 0.8 s against Engram's 33 s
  at SF10.
  It also leads on IC6 and on plain writes with many clients.
- **Neo4j: mixed and plain writes at 64 clients** (write-heavy, write-only and delete-churn).
- **Neo4j: some short lookups** (BI 5, IC7, IS3 and IS7 at SF3, and IC8 at SF10).
- **Neo4j and PostgreSQL: FinBench's transfer paths** (tcr1, tcr2 and tcr5). At SF10 tcr1 takes Engram 638 ms and Neo4j 62 ms.

## How the numbers were taken

| | |
|---|---|
| Machines | Two dedicated cloud servers of one type (48 cores, 192 GB). Everything ran on the first, except Neo4j's SF10 families, which ran on the second. Whether the two are equally fast was not measured |
| Containers | Each engine alone in a container limited to **40 CPUs and 140 GiB**, with its data on a network volume |
| Versions | Engram build 1107, Neo4j **5.26.31 Community**, PostgreSQL **17.11**, all in December 2026 |
| Data | SNB from LDBC's generator: **SF3** has 9.28 M nodes and 52.7 M relationships, **SF10** 30.0 M and 176.6 M. The same data in every engine. FinBench's data comes from this project's own generator |
| Caches | The same cache for each engine: 32 GiB for SNB, stress and LSQB at SF10, and 8 GiB for LSQB at SF3 and FinBench. Other memory comes on top: Engram's adjacency tables and 8 GiB of property columns, Neo4j's 31 GiB heap, PostgreSQL's 256 MB for each sort. |
| Parallelism | Engram and PostgreSQL may use 40 cores for one query. Neo4j Community runs each query on one thread, which is how that edition ships |
| Engram's settings | `--prop-column-restamp --seal-after 1000000 --compact-after 512 --compact-every 14400`, and 40 workers. FinBench also ran with `--expand-truncation`. The other two ran with the cache and memory settings above |
| Protocol | A fresh server for each family, a discarded pass, then recorded passes. At SF3 and SF1 Engram had three starts, with two recorded passes each for most families; the tables show the first pass, and its slowest pass decides a verdict. At SF10 it had **one start**, so the spread there is not known. PostgreSQL's SNB and FinBench figures come from three starts after a `VACUUM` of its tables, shown and judged the same way: the first pass, and its fastest pass decides a verdict |
| Spread | Over the three starts, a query's slowest pass was typically 14% above its fastest. For BI 7 and IC12 it was about twice. PostgreSQL's three starts were typically 7% to 16% apart, and 36% on FinBench at SF1. These ranged further, in ms. SF10: IC1 139 to 678, IC4 919 to 4,178, IC5 4,892 to 12,968, BI 19 60 to 439. SF1: tcr1 8.7 to 35. IS5 went from 1.5 to 2.7 over both sizes. The cause was not looked for |
| Security | Off on all three engines, and Engram's data was not encrypted |
| Time limits | LSQB 30 minutes. BI 15 minutes, and 40 for Engram at SF10. Interactive 15. FinBench 15, and 10 for Engram |
| Answers | Row counts agree between engines on every query that both answered, at every size |

## LSQB

Nine queries that count patterns, such as triangles and friends of friends. All three engines answer all nine at SF3. The widest
gaps are q6 and q9, the friends-of-friends shapes.

| query | Engram SF3 | Neo4j SF3 | PostgreSQL SF3 | Engram SF10 | Neo4j SF10 | PostgreSQL SF10 |
|---|---:|---:|---:|---:|---:|---:|
| q1 | 2,467 | 35,025 | 5,625 | 8,609 | 113,394 | 18,321 |
| q2 | 315 | 6,841 | 1,677 | 933 | 18,129 | 5,318 |
| q3 | 517 | 130,323 | 7,873 | 2,529 | out of memory | 47,621 |
| q4 | 1,266 | 39,498 | 2,851 | 4,505 | 129,639 | 10,067 |
| q5 | 1,288 | 37,406 | 2,262 | 4,508 | 115,680 | 6,795 |
| q6 | 501 | 153,892 | 25,113 | 2,254 | 605,250 | 106,226 |
| q7 | 1,875 | 41,305 | 5,576 | 7,443 | 139,108 | 18,548 |
| q8 | 1,224 | 67,858 | 4,019 | 4,741 | 212,569 | 12,775 |
| q9 | 1,235 | 295,057 | 198,605 | 5,621 | 1,000,465 | 964,469 |

Milliseconds.

## SNB Business Intelligence

Engram and PostgreSQL answer all 28 queries at both sizes. Neo4j answers 20 at SF3 and 17 at SF10, where BI 8 reaches its time limit
and BI 17 its memory limit of 21.7 GiB for a transaction. Neo4j Community cannot run the variants of BI 10, 15, 19 and 20, which
need a library it does not include.

| query | Engram SF3 | Neo4j SF3 | PostgreSQL SF3 | Engram SF10 | Neo4j SF10 | PostgreSQL SF10 |
|---|---:|---:|---:|---:|---:|---:|
| bi1 | 947 | 2,542 | 1,569 | 3,175 | 8,862 | 8,823 |
| bi2a | 470 | 5,547 | 9,328 | 1,721 | 26,134 | 31,858 |
| bi2b | 472 | 5,641 | 8,578 | 1,661 | 26,459 | 31,817 |
| bi3 | 429 | 1,596 | 2,589 | 1,437 | 4,410 | 9,698 |
| bi4 | 6,844 | 9,451 | 71.5 ³ | 21,973 | 42,117 | 237 ³ |
| bi5 | 63.9 | 27.7 | 967 | 303 | 129 | 5,489 |
| bi6 | 2,562 | 13,119 | 52.1 ³ | 15,841 | 88,241 | 205 ³ |
| bi7 | 22.1 | 32.4 | 73.3 | 53.2 | 122 | 261 |
| bi8a | 5,016 | 376,160 | 296 | 32,893 | timed out | 947 |
| bi8b | 4,965 | 392,203 | 301 | 32,444 | timed out | 938 |
| bi9 | 6,834 | 17,164 | 4,711 | 23,212 | 56,572 | 7,704 |
| bi10a | 1,291 | not runnable ¹ | 20,858 | 6,851 | not runnable ¹ | 95,652 |
| bi10b | 1,223 | not runnable ¹ | 21,074 | 6,745 | not runnable ¹ | 89,438 |
| bi11 | 3,651 | 5,394 | 665 | 21,140 | 31,982 | 4,380 |
| bi12 | 2,554 | 20,470 | 370 | 8,586 | 77,068 | 1,154 |
| bi13 | 538 | 1,080 | 3,682 | 2,279 | 4,593 | 14,232 |
| bi14a | 5,361 | 157,459 | 11,331 | 19,309 | 624,227 | 43,615 |
| bi14b | 5,417 | 159,194 | 11,099 | 19,199 | 609,089 | 45,074 |
| bi15a | 13,571 | not runnable ¹ | 4,904 | 45,878 | not runnable ¹ | 15,402 |
| bi15b | 14,474 | not runnable ¹ | 4,877 | 46,499 | not runnable ¹ | 15,638 |
| bi16a | 99.8 | 370 | 147 | 1,160 | 12,023 | 370 |
| bi16b | 76.7 | 372 | 141 | 1,079 | 11,642 | 382 |
| bi17 | 15,590 | 25,912 | 3,121 | 95,641 | out of memory | 16,856 |
| bi18 | 74.3 | 131 | 368 | 4.5 | 6.3 | 11.1 |
| bi19a | 4,070 | not runnable ¹ | 69.3 ³ | 79,311 | not runnable ¹ | 436 ³ |
| bi19b | 3,432 | not runnable ¹ | 70.3 ³ | 75,282 | not runnable ¹ | 439 ³ |
| bi20a | 86.8 | not runnable ¹ | 22.0 ³ | 570 | not runnable ¹ | 177 ³ |
| bi20b | 56.0 | not runnable ¹ | 20.2 ³ | 398 | not runnable ¹ | 176 ³ |

Milliseconds. Neo4j's BI 4 at SF3 is from two fresh starts that ran that query alone. Inside the full family it took 36 to 40 s, and
the cause is not known. Engram's figure is from the family run, so the two were not taken alike.

## SNB Interactive

The read queries of a social network: seven short lookups (IS) and fourteen longer ones (IC).

| query | Engram SF3 | Neo4j SF3 | PostgreSQL SF3 | Engram SF10 | Neo4j SF10 | PostgreSQL SF10 |
|---|---:|---:|---:|---:|---:|---:|
| IC1 | 7.2 | 22.6 | 49.0 | 12.3 | 59.4 | 141 |
| IC2 | not published ² | not published ² | not published ² | not published ² | not published ² | not published ² |
| IC3 | not published ² | not published ² | not published ² | not published ² | not published ² | not published ² |
| IC4 | 178 | 440 | 3,262 | 292 | 826 | 983 |
| IC5 | 7,417 ⁴ | 6,426 | 2,194 | 23,810 ⁴ | 22,372 | 10,072 |
| IC6 | 711 | 4,083 | 96.0 | 2,956 | 14,251 | 268 |
| IC7 | 89.0 | 26.6 | 37.6 | 47.6 | 13.0 | 73.3 |
| IC8 | 7.7 | 12.3 | 28.4 | 28.9 | 5.2 | 30.5 |
| IC9 | 12.9 ⁴ | 7,574 | 497 | 25.8 ⁴ | 26,694 | 1,590 |
| IC10 | 1,118 | 2,209 | 1,094 | 2,298 | 4,789 | 3,452 |
| IC11 | not published ² | not published ² | not published ² | not published ² | not published ² | not published ² |
| IC12 | not published ² | not published ² | not published ² | not published ² | not published ² | not published ² |
| IC13 | 1.4 | 3.0 | 100 | 1.5 | 3.1 | 166 |
| IC14 | 758 | 1,010 | 2,175 | 851 | 1,246 | 3,961 |
| IS1 | 0.32 | 2.4 | 1.3 | 0.39 | 2.1 | 1.4 |
| IS2 | not published ² | not published ² | not published ² | not published ² | not published ² | not published ² |
| IS3 | 8.6 | 5.7 | 7.3 | 12.0 | 7.9 | 17.1 |
| IS4 | 0.23 | 1.1 | 1.6 | 0.25 | 1.2 | 1.4 |
| IS5 | 0.23 | 2.5 | 1.8 | 0.22 | 1.1 | 1.9 |
| IS6 | 0.30 | 1.1 | 2.4 | 0.29 | 0.94 | 2.8 |
| IS7 | 2.0 | 1.3 | 2.4 | 1.0 | 1.5 | 3.4 |

Milliseconds.

## FinBench

Short queries over accounts and transfers, and the mixed result of the four families. Engram loses the transfer paths to both other engines, and wins
most of the rest by a few milliseconds.

| query | Engram SF1 | Neo4j SF1 | PostgreSQL SF1 | Engram SF10 | Neo4j SF10 | PostgreSQL SF10 |
|---|---:|---:|---:|---:|---:|---:|
| tcr1 | 65.0 | 16.1 | 9.1 | 638 | 61.5 | 44.9 |
| tcr2 | 7.9 | 5.8 | 4.2 | 56.0 | 9.5 | 7.2 |
| tcr3 | 0.34 | 3.5 | timed out | 0.45 | 13.4 | timed out |
| tcr4 | 1.1 | 3.0 | 3.7 | 1.1 | 2.3 | 2.6 |
| tcr5 | 13.0 | 6.1 | 3.7 | 30.0 | 5.4 | 3.6 |
| tcr6 | 2.8 | 5.0 | 4.0 | 3.8 | 3.9 | 4.3 |
| tcr7 | 1.7 | 7.8 | 3.9 | 2.8 | 3.4 | 2.7 |
| tcr8 | 56.7 | 41.2 | 1,211 | 2,572 | 3,567 | 11,662 |
| tcr9 | 2.3 | 3.7 | 3.7 | 3.4 | 5.0 | 3.3 |
| tcr10 | 1.0 | 5.4 | 1.8 | 1.2 | 5.1 | 2.0 |
| tcr11 | 0.35 | 2.2 | 2.3 | 0.47 | 1.6 | 2.3 |
| tcr12 | 0.45 | 2.7 | 2.6 | 0.49 | 1.9 | 2.5 |

Milliseconds.

⁴ See the note under [The standing](#the-standing). ² See the same note. ¹ Needs the APOC or Graph Data Science library. For these, Engram runs its own text, which calls its built-in procedures. ³ PostgreSQL reads a table that LDBC's scripts build before the timer starts, so the time
is shown and not compared. IC7 and IC10 ran on both graph engines over a copy of the data that stores dates as milliseconds,
because LDBC's text does arithmetic on them.

## Stress: ten mixed workloads at 1 to 64 clients

Each cell is operations a second for Engram / Neo4j / PostgreSQL. `*` marks a
level that is not quotable: racing inserts of one unique value run one at a time on Engram, so more clients do not help.

**SF3**

| profile | 1 client | 8 clients | 32 clients | 64 clients |
|---|---:|---:|---:|---:|
| read-only | 429 / 143 / 212 | 2,742 / 1,062 / 1,210 | 7,423 / 3,109 / 1,500 | 7,836 / 3,408 / 1,450 |
| read-heavy | 379 / 139 / 212 | 2,479 / 1,075 / 1,224 | 5,603 / 3,179 / 1,561 | 7,133 / 3,547 / 1,529 |
| balanced | 323 / 143 / 278 | 1,412 / 1,151 / 1,610 | 4,072 / 3,773 / 3,073 | 5,670 / 5,133 / 2,918 |
| write-heavy | 321 / 206 / 372 | 1,524 / 1,280 / 1,617 | 4,669 / 4,246 / 6,846 | 4,238 / 6,650 / 12,587 |
| write-only | 410 / 234 / 418 | 1,804 / 1,425 / 1,722 | 4,891 / 4,467 / 6,559 | 4,481 / 5,795 / 12,793 |
| contention | 356 / 179 / 270 | 1,410 / 635 / 895 | 5,188 / 695 / 810 | 8,749 / 713 / 744 |
| rel-create | 293 / 240 / 460 | 1,548 / 1,568 / 1,917 | 6,422 / 4,956 / 7,051 | 8,076 / 6,625 / 13,354 |
| rel-hub | 355 / 245 / 418 | 1,859 / 1,385 / 1,855 | 6,488 / 4,993 / 6,518 | 8,870 / 6,490 / 14,024 |
| unique-create | 443 / 320 / 442 | 429 / 331 / 445 | 375* / 314 / 369 | 328* / 288 / 337 |
| delete-churn | 411 / 256 / 486 | 1,706 / 1,480 / 1,894 | 5,248 / 4,807 / 7,287 | 5,279 / 8,058 / 13,078 |

**SF10**

| profile | 1 client | 8 clients | 32 clients | 64 clients |
|---|---:|---:|---:|---:|
| read-only | 215 / 78 / 114 | 1,351 / 633 / 666 | 3,401 / 2,066 / 837 | 3,409 / 2,180 / 825 |
| read-heavy | 198 / 84 / 127 | 1,373 / 661 / 701 | 3,232 / 2,042 / 879 | 3,455 / 2,226 / 859 |
| balanced | 224 / 122 / 164 | 1,121 / 849 / 1,030 | 3,481 / 2,615 / 1,586 | 4,442 / 3,488 / 1,573 |
| write-heavy | 268 / 198 / 346 | 1,439 / 1,267 / 1,607 | 4,449 / 3,914 / 6,111 | 3,893 / 6,418 / 10,908 |
| write-only | 380 / 176 / 388 | 1,624 / 1,241 / 1,712 | 4,708 / 3,754 / 6,525 | 4,217 / 6,362 / 12,622 |
| contention | 231 / 124 / 184 | 1,191 / 652 / 804 | 4,017 / 635 / 755 | 6,302 / 662 / 753 |
| rel-create | 293 / 244 / 454 | 1,285 / 1,423 / 1,890 | 5,351 / 4,887 / 7,238 | 7,761 / 7,351 / 14,128 |
| rel-hub | 340 / 220 / 448 | 1,592 / 1,331 / 1,818 | 6,429 / 4,415 / 7,204 | 8,994 / 6,869 / 13,854 |
| unique-create | 423 / 300 / 411 | 454 / 340 / 451 | 384* / 328 / 377 | 340* / 313 / 333 |
| delete-churn | 381 / 241 / 363 | 1,753 / 1,327 / 1,722 | 5,965 / 4,570 / 6,563 | 5,392 / 7,604 / 12,755 |

With 64 clients at SF3, Engram answers 7,836 read requests a second, and completes 8,749 updates a second when every client
writes to one record. Its slowest 1% of those reads take 118 ms or more. Neo4j is ahead at 64 clients on write-heavy, write-only
and delete-churn. PostgreSQL is ahead there on every profile that mostly writes, apart from contention and, at SF10, unique-create. Each figure is
from one run, except that Neo4j's and PostgreSQL's SF10 write-heavy rows are the median of three. Every integrity check on
Engram passed. [Stress testing](../development/benchmarking-stress.md) describes the profiles.

## BI 17, checked by value

Equal row counts cannot show a wrong value. At SF3, the rows of 41 queries were also compared with PostgreSQL's one by one, BI 17
among them. 29 were identical as printed. In seven, the engines kept different rows that tie at the `LIMIT`. IC14 is equal when a path is read
as a set of people. The rest differ because LDBC's Cypher and SQL texts ask different things, as in IC12.

## What these numbers do not say

- **One start at SF10** for Engram and Neo4j. PostgreSQL had three for SNB and FinBench.
- **Neo4j is the Community edition.** Its Enterprise parallel runtime was not measured.
- **PostgreSQL ran LDBC's own SQL**, with the indexes and precomputed tables that LDBC's scripts create.
- **SF10 is the largest size.** SF30 and SF100 were not run.
- **Kuzu, LadybugDB and other graph databases** were not run.

## Fair use and attribution

This is not an LDBC Benchmark. This is not an implementation of an LDBC Benchmark. These are not LDBC Benchmark Results.

The workloads on this page are derived from benchmarks of the Linked Data Benchmark Council (LDBC): the Social Network Benchmark's Interactive and Business Intelligence workloads, FinBench, Graphalytics, and LSQB. They were run with this project's own harness, time limits and rules, and nothing was audited; in SNB and FinBench the parameters were derived by this project from the data, not taken from LDBC's curated parameter sets. How each family varies from the standard:

| family | how the work varies from the standard |
|---|---|
| LSQB | LSQB is not one of LDBC's four benchmarks and provides no auditing guidelines; an LSQB number can never be an LDBC Benchmark Result, on two independent grounds |
| SNB Interactive | read half only; no update stream, no driver, no TCR, no 95%-on-time gate, no ACID suite, no recovery test; per-query latency reported, not ops/s |
| SNB Business Intelligence | read half only; no write batches, therefore no `power@SF` and no `throughput@SF`; power-batch sequencing not reproduced |
| FinBench | read half only; no write or read-write operations; no ops/s; the truncation tie-break is an Engram extension the specification does not define |
| Graphalytics | validated against shipped reference output; no competition submission; single-engine; scale classes above S not run |

**Attribution.** The benchmark specifications, query texts and data generators these workloads start from are the work of the Linked Data Benchmark Council (<https://ldbcouncil.org>). LDBC's benchmark specifications are licensed under the Creative Commons Attribution 4.0 International licence ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)). LDBC has not reviewed or endorsed these measurements.
