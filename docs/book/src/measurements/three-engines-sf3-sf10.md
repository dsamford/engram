# Three engines at SF1, SF3 and SF10

> **These figures are from a build of 30 December 2026, two days before 0.3.2 was finished.** Two defaults have changed since, and
> both make reading faster. The queries that showed the need were [tried again](#tried-again-after-two-defaults-changed), and are up to
> 35 times faster. **Nobody has run the whole benchmark on 0.3.2 yet.** It comes with 0.3.3.
>
> Nearly every figure of Engram's here was taken on a store that 0.3.2 would merge by itself. How that changes them is known
> for the ones tried again alone.

> This is not an LDBC Benchmark. This is not an implementation of an LDBC Benchmark. These are not LDBC Benchmark Results.
> The workloads are derived from LDBC's published query texts and data generators, and were run with this project's own harness,
> parameters and rules, without an audit.

## The standing

| family | size | answered (Engram / Neo4j / PostgreSQL) | Engram against Neo4j | Engram against PostgreSQL |
|---|---|---|---|---|
| SNB Interactive | SF1 | 21 / 21 / 21 of 21 | faster on 16 of 20, slower on 2 (typically 3.4×) | faster on 13 of 20, slower on 6 (typically 2.5×) |
| SNB Interactive | SF3 | 21 / 21 / 21 of 21 | faster on 14 of 20, slower on 2 (typically 3.4×) | faster on 12 of 20, slower on 3 (typically 3.2×) |
| SNB Interactive | SF10 | 21 / 21 / 21 of 21 | faster on 15 of 20, slower on 3 (typically 2.1×) | faster on 15 of 20, slower on 3 (typically 2.6×) |
| SNB Business Intelligence | SF3 | 28 / 22 / 28 of 28 | faster on 18 of 22, slower on 4 (typically 4.2×) | faster on 15 of 22, slower on 7 (typically 1.7×) |
| SNB Business Intelligence | SF10 | 27 / 19 / 28 of 28 | faster on 16 of 19, slower on 3 (typically 3.5×) | faster on 12 of 21, slower on 9 (typically 1.4×) |
| LSQB | SF3 | 9 / 9 / 9 of 9 | faster on 9 of 9, slower on 0 (typically 52.9×) | faster on 9 of 9, slower on 0 (typically 7.1×) |
| LSQB | SF10 | 9 / 8 / 9 of 9 | faster on 8 of 8, slower on 0 (typically 43.2×) | faster on 9 of 9, slower on 0 (typically 6.6×) |
| FinBench | SF1 | 12 / 12 / 11 of 12 | faster on 8 of 12, slower on 4 (typically 1.6×) | faster on 8 of 11, slower on 3 (typically 1.7×) |
| FinBench | SF10 | 12 / 12 / 11 of 12 | faster on 9 of 12, slower on 3 (typically 1.7×) | faster on 5 of 11, slower on 4 (typically 0.9×) |

A query counts as faster only if Engram's slowest counted pass beats the other engine's fastest one by 3% or more, and as slower the
other way round. The rest are level. "Typically" is the geometric mean of the other engine's time over Engram's: under 1×, Engram is the
slower one. IC9 is not counted: see note ⁴. BI at SF10 is one counted pass on Engram and on Neo4j, so its verdicts are the least certain.
FinBench and LSQB at SF3 were run with more cache for Engram than for the others.

### Where Engram loses

- **The heavy BI queries, to PostgreSQL.** BI 8: 309 ms against 4,823 at SF3, and
  830 against 40,177 at SF10. BI 17: 3 s against 29 s at SF3, and at SF10 17 s, where Engram did not
  finish. Also BI 11, 12 and 15, and at SF10 BI 9 and 16.
- **BI 5 and BI 10, to Neo4j** at both sizes, by two to three times. BI 17 at SF3, by a little.
- **Several Interactive queries, to PostgreSQL:** IC3 at every size. IC5 and IC7 at SF1 and SF3. IC10, IS2 and IS3 at SF1. IC6 and IC11 at SF10.
- **IC7 and IS2, to Neo4j** at every size, by three to seven times. IS3 at SF10.
- **FinBench's transfer paths** (tcr1, tcr2, tcr5), to both. tcr1 at SF10: 594 ms against 62.9 and 41.8.
  Against Neo4j also tcr8 at SF1, and against PostgreSQL tcr9 at SF10.
- **Writes with many clients.** At 64 clients and both sizes PostgreSQL is ahead on six of the ten load profiles, and Neo4j on
  seven: every one that writes, but for many clients on one record.
- **Large batches of keys**, to both, from 100 keys up.
- **Loading.** SF3 took 69 minutes over the network protocol. Neo4j's offline import took 2 minutes, PostgreSQL's COPY 8.
- **Shortest paths by `SHORTEST`.** Finding shortest paths with `SHORTEST k` and `ALL SHORTEST` between two people was hundreds to many
  thousands of times slower than Neo4j in a first run. `SHORTEST 5` ran out of memory. The last node stood inside the
  path there, on all three engines. [Found first](../using/cypher-support-paths.md#what-makes-a-search-slow), Engram's search ends early; that form was not measured here. The answers haven't been compared yet, so there are no
  figures here. `shortestPath()` is another way through the engine: IC13 uses it, and takes 1.4 ms at SF3.
- **Full-text search** was hundreds of times slower than Neo4j in some kinds of question, in one run.

### Where Engram wins

- **Pattern counting (LSQB):** fastest on all nine queries at both sizes.
- **Most of BI against Neo4j,** and the scans and groupings against PostgreSQL (BI 1, 2, 3, 13, 14, and 10).
- **Most of Interactive** against both, at every size.
- **Short lookups by key** (IS1, IS5, IS6): half a millisecond or less.
- **Reads with many clients,** and many clients writing to one record.

### Against the figures published with 0.3.0

The figures of 0.3.0 were of an older build with other settings, among them four that favour writing, and of stores merged beforehand. These here run with
nearly every setting as shipped, on stores that were not merged. **Some are clearly worse:**

- **Writing with 8 clients or more.** Most profiles that write do a fifth to a half less than published then. **In the three tried again, most of that is the merge that follows a
  load**, which was running beside them: see [below](#writing-beside-the-merge-after-a-load). With one client most are close, but write-only and rel-hub at SF3 did a quarter less, and that is not explained.
- **BI 17**: 29 s against 16 at SF3, and not finished against 96 s at SF10. On a merged store it took [98 s](#tried-again-after-two-defaults-changed).
- **Slower by 10 to 30%:** BI 14 and IC14 at both sizes. BI 15a, BI 16b and LSQB q8 at SF3. BI 4, 8, 12 and 15b, IC13, and LSQB q1, q5, q6 and q8 at SF10.
  FinBench's tcr1, 2, 5, 8, 11 and 12 at SF1.
- **Lookups of under a millisecond:** IS1, IS4, IS5 and IS6 at SF3 by about 0.1 ms. At SF10 IS5 took 0.50 ms against 0.22, and IS4 2.0 against 0.25.

28 others are faster by more than 10%. Except for writing, nobody has measured which part of this is the build, and which the settings and the state of the stores.

### Writing beside the merge after a load

**These are figures of 0.3.2 itself, the only ones on this page.** One store at SF3, 30 seconds a level, each run on a fresh copy. Commits a second, first and second run. Three of
the ten profiles were tried, at this size alone. On the merged store small merges still ran now and then:

| profile | clients | published with 0.3.0 | merge running | merged | merged, with 0.3.0's settings |
|---|--:|--:|--:|--:|--:|
| rel-hub | 8 | 1,859 | 974 and 982 | 1,647 and 1,712 | 1,643 and 1,627 |
| rel-hub | 64 | 8,870 | 6,460 and 6,026 | 8,468 and 8,581 | 8,507 and 9,080 |
| write-heavy | 8 | 1,524 | 965 and 843 | 1,570 and 1,484 | 1,488 and 1,525 |
| write-heavy | 64 | 4,238 | 3,501 and 3,320 | 3,971 and 4,181 | 4,161 and 4,172 |
| write-only | 8 | 1,804 | 1,049 and 1,021 | 1,550 and 1,653 | 1,750 and 1,671 |
| write-only | 64 | 4,481 | 3,451 and 3,445 | 4,404 and 4,559 | 4,185 and 4,455 |

- **While the merge ran, writing was 32 to 43% slower with 8 clients, and 12 to 30% with 64.** So the write figures further down are those of a store
  being merged. It took 6 minutes at SF3 and 20 at SF10.
- **Once merged, the settings as shipped write about as fast as those of 0.3.0's figures.**
- **Against the published figures, a merged store is level with 64 clients.** With 8 clients rel-hub stays 8 to 11% under it, and write-only 8 to 14%. That is
  not explained, and neither is the quarter less with one client in the full run.

## Tried again after two defaults changed

These are **not part of the full run**, and not of the released program: they ran on 31 December on the same build of 30 December, with the
new behaviour switched on by hand. Every other query may have changed as well, and has not been measured.

| what | in the full run's state | in the new state | faster | how it was tried |
|---|--:|--:|--:|---|
| BI 17 at SF10 | not finished in 880 s | **98 s** | more than 8× | the same store, merged into one piece: one start, second pass. The first took 128 s |
| BI 17 at SF10 | – | 99 and 103 s | | another load of the same data, in two pieces: two starts |
| tcr1 at SF1, while another client writes | 499 ms | **103 ms** | 4.8× | two starts of two passes each way |
| tcr2 at SF1, while another client writes | 425 ms | **12.1 ms** | 35× | the same |
| a query over cached columns, while another client writes | 716 ms | **49 ms** | 14× | three runs of 90 s each way |
| that client's writes, average | 344 a second | 334 a second | 3% slower | the same runs. That is within their spread |

**The two changes:**

- **A store that was loaded and then only read is merged in the background.** Before, it kept every piece its load had left, 113 at SF10, and
  each read asked them all. The merge at SF10 took 20 minutes and wrote 42 GB. See [Updating](../release-notes-0-3-2.md#updating).
- **Cached columns stay when a commit has nothing to do with them.** Before, any commit made the next query read them again. See
  [Merging commits into a column](../architecture/derived-structures-property-columns.md#merging-commits-into-a-column).

## SNB Interactive

**SF1**

| query | Engram SF1 | Neo4j SF1 | PostgreSQL SF1 |
|---|---:|---:|---:|
| IC1 | **4.9** | 15.2 | 53.5 |
| IC2 | **1.3** | 484 | 278 |
| IC3 | 1,243 | 3,392 | **359** |
| IC4 | **111** | 404 | 2,989 |
| IC5 ⁴ | 1,490 | 2,789 | **1,280** |
| IC6 | 76.2 (37.5 to 76.3) | 1,675 | **42.0** |
| IC7 | 233 | 33.6 | **28.7** |
| IC8 | **11.7** | 29.0 | 28.9 |
| IC9 ⁴ | **7.5** (7.2 to 13.4) | 3,251 | 229 |
| IC10 | 742 | 858 | **364** |
| IC11 | **16.9** | 62.6 | 25.1 |
| IC12 | **205** | 1,648 | 611 |
| IC13 | **1.2** | 3.8 | 61.8 |
| IC14 | **1,074** | 2,372 | 3,052 |
| IS1 | **0.46** | 2.6 | 1.2 |
| IS2 | 41.6 | **13.0** | 24.2 |
| IS3 | 6.6 | 8.6 | **4.4** |
| IS4 | **0.35** | 2.2 | 1.1 |
| IS5 | **0.40** | 1.9 | 1.5 |
| IS6 | **0.40** | 2.1 | 2.4 |
| IS7 | **1.3** | 3.2 | 2.4 |

**SF3 and SF10**

| query | Engram SF3 | Neo4j SF3 | PostgreSQL SF3 | Engram SF10 | Neo4j SF10 | PostgreSQL SF10 |
|---|---:|---:|---:|---:|---:|---:|
| IC1 | **6.3** | 20.6 | 49.1 | **13.1** | 46.7 | 151 (140 to 671) |
| IC2 | **1.7** | 571 | 467 | **751** | 1,151 | 1,065 |
| IC3 | 2,224 | 8,329 | **1,235** | 5,228 | 27,901 | **3,425** |
| IC4 | **143** | 472 | 3,279 | **222** | 861 | 965 (927 to 4,171) |
| IC5 ⁴ | 4,257 | 7,106 | **2,162** | 13,363 | 23,589 | **10,532** (5,053 to 11,520) |
| IC6 | 107 | 4,522 | **94.6** | 363 | 15,113 | **265** |
| IC7 | 89.8 | **23.0** | 37.2 | 48.3 | **12.6** | 72.8 |
| IC8 | **6.9** | 13.8 | 28.9 | **5.7** | 8.0 | 26.1 |
| IC9 ⁴ | **12.1** | 8,375 | 486 | **23.2** | 28,259 | 1,601 |
| IC10 | 1,168 | 2,114 | **1,107** | **2,404** | 4,416 | 3,615 |
| IC11 | **40.9** (37.4 to 83.5) | 105 | 44.7 | 121 | 211 | **79.1** |
| IC12 | **243** | 4,243 | 1,075 | **290** | 2,887 | 4,481 |
| IC13 | **1.4** | 2.8 | 99.6 | **1.7** | 3.5 | 167 |
| IC14 | **919** | 1,144 | 2,429 | **1,101** | 1,297 | 3,451 |
| IS1 | **0.42** | 2.5 | 1.3 | **0.38** | 2.2 | 1.4 |
| IS2 | 28.3 | **9.5** | 25.8 | 14.6 | **4.7** | 16.3 |
| IS3 | 9.3 | **6.8** | 8.2 | 12.5 | **8.5** | 16.7 |
| IS4 | **0.30** | 1.7 (0.99 to 2.4) | 1.5 | 2.0 | **1.2** | 1.3 |
| IS5 | **0.33** | 2.9 (1.7 to 4.1) | 1.9 | **0.50** | 1.1 | 1.7 |
| IS6 | **0.35** | 1.5 (0.95 to 2.1) | 2.5 | **0.34** | 1.0 | 2.6 |
| IS7 | **1.6** | 1.7 (1.2 to 2.1) | 2.9 | **1.1** | 1.9 | 3.2 |

Milliseconds. The lowest median of a row and size is in bold; a bold figure can still count as slower or level above, when one of its passes was slow.
⁴ Engram answers IC5 and IC9 by a plan that a small change to the query's text can lose. IC9 is therefore not counted as a win.
IC7 and IC10 ran on both graph engines over a copy of the data that stores dates as milliseconds, because LDBC's text does arithmetic on them.

## SNB Business Intelligence

| query | Engram SF3 | Neo4j SF3 | PostgreSQL SF3 | Engram SF10 | Neo4j SF10 | PostgreSQL SF10 |
|---|---:|---:|---:|---:|---:|---:|
| bi1 | **693** | 2,538 | 1,566 | **3,217** | 9,647 | 8,281 |
| bi2a | **485** | 6,005 | 9,410 | **1,677** | 26,816 | 31,858 |
| bi2b | **484** | 5,982 | 9,009 | **1,655** | 27,459 | 32,341 |
| bi3 | **358** | 1,586 | 2,561 | **1,392** | 4,498 | 8,927 |
| bi4 | **6,992** | 10,041 | 73.2 ³ | **26,424** | 43,758 | 217 ³ |
| bi5 | 67.2 | **27.9** | 951 | 275 | **132** | 5,343 |
| bi6 | **2,622** | 13,758 | 53.6 ³ | **16,159** | 89,222 | 203 ³ |
| bi7 | **17.4** | 32.6 | 76.0 | **52.8** | 124 | 249 |
| bi8a | 4,823 | 367,638 | **309** | 40,177 | timed out | **830** |
| bi8b | 4,876 | 366,198 | **300** | 40,509 | timed out | **873** |
| bi9 | **2,522** | 16,695 | 4,757 | 7,945 | 56,115 | **7,287** |
| bi10a | 1,102 | **561** ² | 21,903 | 5,116 | **1,550** ² | 91,478 |
| bi10b | 974 | **358** ² | 21,953 | 5,067 | **1,532** ² | 84,811 |
| bi11 | 3,551 | 5,707 | **686** | 21,393 | 36,144 | **4,380** |
| bi12 | 2,547 | 21,114 | **377** | 10,234 | 83,743 | **1,154** |
| bi13 | **570** | 1,127 | 3,668 | **2,468** | 4,377 | 13,750 |
| bi14a | **6,227** | 162,469 | 11,619 | **23,598** | 560,110 | 43,615 |
| bi14b | **6,196** | 163,365 | 11,512 | **23,521** | 576,257 | 44,243 |
| bi15a | 15,074 | no figure ¹ | **4,920** | 50,198 | no figure ¹ | **15,611** |
| bi15b | 15,087 | no figure ¹ | **4,931** | 51,211 | no figure ¹ | **15,494** |
| bi16a | **98.0** | 376 | 144 | 1,250 | 9,118 | **356** |
| bi16b | **92.8** | 374 | 144 | 1,174 | 8,969 | **357** |
| bi17 | 29,389 | 25,417 | **3,121** | not finished ⁵ | out of memory | **16,963** |
| bi18 | **74.7** | 130 | 368 | **4.0** | 6.4 | 11.5 |
| bi19a | 3,855 | no figure ¹ | 68.5 ³ | 74,373 | no figure ¹ | 60.0 ³ (59.6 to 436) |
| bi19b | 3,383 | no figure ¹ | 69.4 ³ | 70,492 | no figure ¹ | 62.2 ³ (59.5 to 439) |
| bi20a | 49.9 | no figure ¹ | 21.3 ³ | 401 | no figure ¹ | 177 ³ |
| bi20b | 17.4 | no figure ¹ | 21.9 ³ | 127 | no figure ¹ | 176 ³ |

Milliseconds. ¹ No Neo4j figure. LDBC's text for BI 15, 19 and 20 needs the Neo4j Graph Data Science library. The licence that comes with that library does
not grant a published comparison, so it was not used. ² With Neo4j's APOC library, timed by this project's small client: the median of the second and third run of three.
Engram runs its own text for these four queries, which calls its built-in procedures. ³ PostgreSQL reads a table that LDBC's scripts build before the timer starts: shown,
not compared, and never bold. A row where no two engines are compared has no bold figure. ⁵ Stopped after 880 s. It was [tried again](#tried-again-after-two-defaults-changed) since.
Neo4j's BI 4 at SF3 is from two starts that ran that query alone, on a second server of the same type. Inside the full family it took 37 s, and the cause is not known.
Neo4j ran out of its memory for one transaction on BI 17 at SF10, and out of time on BI 8.

## LSQB

| query | Engram SF3 | Neo4j SF3 | PostgreSQL SF3 | Engram SF10 | Neo4j SF10 | PostgreSQL SF10 |
|---|---:|---:|---:|---:|---:|---:|
| q1 | **2,594** | 33,068 | 5,680 | **9,701** | 143,054 | 18,321 |
| q2 | **304** (280 to 680) | 6,916 | 1,710 | **940** | 20,262 | 5,318 |
| q3 | **496** | 126,300 | 7,837 | **2,517** | out of memory | 47,621 |
| q4 | **1,236** | 37,357 | 2,859 | **4,591** | 137,809 | 10,067 |
| q5 | **1,366** | 35,601 | 2,282 | **5,667** | 126,171 | 6,795 |
| q6 | **548** | 151,870 | 25,254 | **2,672** | 755,501 | 106,226 |
| q7 | **1,950** | 40,726 | 5,606 | **6,637** | 148,719 | 18,548 |
| q8 | **1,368** | 64,510 | 4,033 | **5,344** | 229,713 | 12,775 |
| q9 | **1,278** | 261,630 | 193,213 | **6,063** | 1,262,382 | 964,469 |

Milliseconds. **At SF3 Engram had 32 GiB of cache here, the other two 8.** At SF10 all three had 32. Neo4j's q3 at SF10 ran out of its memory for one
transaction.

## FinBench

| query | Engram SF1 | Neo4j SF1 | PostgreSQL SF1 | Engram SF10 | Neo4j SF10 | PostgreSQL SF10 |
|---|---:|---:|---:|---:|---:|---:|
| tcr1 | 86.7 | **14.0** | 32.3 (8.9 to 34.0) | 594 | 62.9 | **41.8** |
| tcr2 | 9.5 | 5.6 | **4.0** | 55.6 | 13.6 | **6.7** |
| tcr3 | **0.34** | 3.4 | timed out | **0.41** | 17.2 | timed out |
| tcr4 | **1.2** | 2.9 | 3.6 | **1.1** | 4.1 | 2.5 |
| tcr5 | 16.1 | 5.5 | **3.5** | 28.3 | 7.0 | **3.8** |
| tcr6 | **3.0** | 4.9 | 4.2 | **4.0** | 5.5 | 4.1 |
| tcr7 | **1.7** | 4.5 | 3.6 | 2.7 | 3.7 | **2.5** |
| tcr8 | 62.8 | **41.2** | 1,229 | **2,723** | 3,576 | 12,157 |
| tcr9 | **2.5** | 4.4 | 3.7 | 3.5 | 5.2 | **3.1** |
| tcr10 | **1.1** | 4.1 | 1.7 | **1.2** | 4.8 | 2.0 |
| tcr11 | **0.44** | 1.9 | 2.0 | **0.40** | 2.4 | 2.1 |
| tcr12 | **0.53** | 2.1 | 2.4 | **0.50** | 2.5 | 2.2 |

Milliseconds. **Engram had 32 GiB of cache here, the other two 8.** PostgreSQL's tcr3 reached its 15 minutes in every pass.

## Load: ten profiles at 1 to 64 clients

Operations a second, Engram / Neo4j / PostgreSQL. `*`: not a fair measure of that many clients, because Engram runs racing inserts of one
unique value one at a time.

**SF3**

| profile | 1 client | 8 clients | 32 clients | 64 clients |
|---|---:|---:|---:|---:|
| read-only | 497 / 143 / 212 | 2,993 / 1,062 / 1,210 | 7,772 / 3,109 / 1,500 | 7,973 / 3,408 / 1,450 |
| read-heavy | 457 / 139 / 212 | 2,575 / 1,075 / 1,224 | 4,718 / 3,179 / 1,561 | 5,958 / 3,547 / 1,529 |
| balanced | 302 / 143 / 278 | 942 / 1,151 / 1,610 | 3,137 / 3,773 / 3,073 | 4,677 / 5,133 / 2,918 |
| write-heavy | 307 / 206 / 372 | 1,023 / 1,280 / 1,617 | 3,593 / 4,246 / 6,846 | 3,454 / 6,650 / 12,587 |
| write-only | 313 / 234 / 418 | 980 / 1,425 / 1,722 | 3,262 / 4,467 / 6,559 | 3,470 / 5,795 / 12,793 |
| contention | 381 / 179 / 270 | 1,376 / 635 / 895 | 3,726 / 695 / 810 | 6,372 / 713 / 744 |
| rel-create | 295 / 240 / 460 | 902 / 1,568 / 1,917 | 3,703 / 4,956 / 7,051 | 5,308 / 6,625 / 13,354 |
| rel-hub | 263 / 245 / 418 | 761 / 1,385 / 1,855 | 3,244 / 4,993 / 6,518 | 5,436 / 6,490 / 14,024 |
| unique-create | 401 / 320 / 442 | 394 / 331 / 445 | 207* / 314 / 369 | 189* / 288 / 337 |
| delete-churn | 351 / 256 / 486 | 1,517 / 1,480 / 1,894 | 4,072 / 4,807 / 7,287 | 4,357 / 8,058 / 13,078 |

**SF10**

| profile | 1 client | 8 clients | 32 clients | 64 clients |
|---|---:|---:|---:|---:|
| read-only | 224 / 78 / 114 | 1,562 / 633 / 666 | 3,471 / 2,066 / 837 | 3,479 / 2,180 / 825 |
| read-heavy | 230 / 84 / 127 | 1,414 / 661 / 701 | 3,112 / 2,042 / 879 | 3,420 / 2,226 / 859 |
| balanced | 229 / 122 / 164 | 884 / 849 / 1,030 | 2,183 / 2,615 / 1,586 | 3,209 / 3,488 / 1,573 |
| write-heavy | 265 / 198 / 346 | 848 / 1,267 / 1,607 | 2,756 / 3,914 / 6,111 | 2,916 / 6,418 / 10,908 |
| write-only | 342 / 176 / 388 | 886 / 1,241 / 1,712 | 2,678 / 3,754 / 6,525 | 3,206 / 6,362 / 12,622 |
| contention | 270 / 124 / 184 | 1,225 / 652 / 804 | 2,908 / 635 / 755 | 3,514 / 662 / 753 |
| rel-create | 297 / 244 / 454 | 860 / 1,423 / 1,890 | 2,918 / 4,887 / 7,238 | 5,176 / 7,351 / 14,128 |
| rel-hub | 331 / 220 / 448 | 1,033 / 1,331 / 1,818 | 3,251 / 4,415 / 7,204 | 4,292 / 6,869 / 13,854 |
| unique-create | 416 / 300 / 411 | 346 / 340 / 451 | 213 / 328 / 377 | 150* / 313 / 333 |
| delete-churn | 332 / 241 / 363 | 1,284 / 1,327 / 1,722 | 4,351 / 4,570 / 6,563 | 3,942 / 7,604 / 12,755 |

- **Engram was merging its whole store beside every profile that writes**, from the end of the first level on. What that costs was not measured.
- No check of stored data after Engram's runs failed: no lost end of a relationship, no duplicate of a unique value.
- **Engram stood still for seconds at SF10 with 64 clients**, on balanced and contention for five seconds each, and on rel-hub for two. The harness marks
  the three levels as failed for that, and the averages above include the standstill.
- Each figure is one run; write-heavy at SF10 is the median of three on every engine.

## Batches of keys

Reading many nodes by their keys in one statement at SF3, nothing else running. Median, ms.

| keys | Engram | Neo4j | PostgreSQL |
|--:|--:|--:|--:|
| 1 | 0.10 | 1.3 | **0.08** |
| 10 | 0.16 | 0.59 | **0.10** |
| 100 | 0.90 | 0.74 | **0.20** |
| 1,000 | 9.1 | 3.2 | **1.4** |
| 10,000 | 124 | 45.6 | **17.0** |

Engram and Neo4j: 200 repeats of the first of three spellings. PostgreSQL: 20 repeats after an uncounted one, timed by its own
client.

## What is missing

These were begun and are not complete, so they have no figures here:

- **Batches of keys at SF10:** the constraint they need was not built within the run's 880 s.
- **Full-text search:** the run was stopped while another client wrote, because questions waited for minutes.
- **`SHORTEST` and counted paths:** measured, but the answers are not compared yet.
- **Vector search:** Neo4j found 72% of the ten nearest, less than the 95% the test asks for, so the times can't be set side by side.
- **Several databases in one server:** measured, not judged yet.
- **Graph algorithms:** measured on Engram alone.
- **Places** (points and distances): not run.

## How the numbers were taken

| | |
|---|---|
| Machine | One dedicated cloud server (48 cores, 192 GB) for all three engines, but for one figure: Neo4j's BI 4 at SF3 |
| Dates, 2026 | Engram: 30 and 31 December. Neo4j: 23 to 25 December, and 30 December for SF1, BI and LSQB at SF10, and BI 10. PostgreSQL: 23 and 24 December, and 30 December for SF1. On 30 December Interactive at SF3 was asked again on both, to see whether the machine was still the same: Neo4j took up to 10% longer than before, PostgreSQL up to 3% |
| Containers | Each engine alone, limited to **40 CPUs and 140 GiB**, with its data on a network volume |
| Versions | Engram: a build of 30 December, before 0.3.2. Neo4j **5.26.31 Community**. PostgreSQL **17.11** |
| Data | SNB from LDBC's generator: SF3 has 9.28 M nodes and 52.7 M relationships, SF10 30.0 M and 176.6 M. The same data in every engine. FinBench's data comes from this project's own generator |
| State of the stores | Engram: loaded over the network, restarted, its indexes ready, **not merged**: 11 or 12 pieces at SF1 and SF3, 113 at SF10, 14 for LSQB, IC7 and IC10 at SF10, 40 for BI 10, 15, 19 and 20 at SF3, 8 and 4 for FinBench. Neo4j: imported offline, restarted. PostgreSQL: loaded, vacuumed and analysed |
| Cache | 32 GiB for every engine, **but 8 GiB for Neo4j and PostgreSQL in FinBench and in LSQB at SF3**. On top of it, Engram has its adjacency tables and 8 GiB for property columns. Neo4j has a 31 GiB heap, PostgreSQL 256 MB for each sort |
| Threads | Engram and PostgreSQL may use 40 cores for one query. Neo4j Community runs a query on one thread, as that edition ships |
| Engram's settings | Every start: `--paged-cache-mb 32768 --prop-column-budget-mb 8192 --read-timeout-secs 0`, with `MIMALLOC_ALLOW_THP=0` and `ENGRAM_ALGO_BYTE_CEILING=8589934592` in the environment. FinBench also has `--expand-truncation`, which its queries are defined with. The rest is as shipped |
| Time limits | 15 minutes for Interactive, FinBench and BI, and 880 s on Engram and in Neo4j's runs of 30 December. LSQB 30 minutes on Neo4j and PostgreSQL, 880 s on Engram |
| Passes | One uncounted pass first. A start's figure is the median of its counted passes, and the table shows the median of the starts. In brackets: the lowest and highest start, where they lie more than 1.5 times apart |
| Starts | Engram three at SF1 and SF3, one at SF10. Neo4j three for Interactive at SF1, two at SF3, one at SF10. PostgreSQL three, one for LSQB. FinBench's SF1 counts as SF3 here |
| Counted passes in a start | Two. One for BI at SF10, for BI 17, for Neo4j's LSQB, and for PostgreSQL's LSQB at SF10 |
| Security | Off on all three engines, and Engram's data was not encrypted |
| Answers | Every query answered by two engines gave the same number of rows. Against Neo4j the rows were also compared one by one and were all equal: 21 queries at SF1, 52 at SF3 and FinBench's SF1, and 50 at SF10, and BI 10 at both sizes. Not compared with Neo4j: BI 15, 17, 19 and 20, and BI 8 at SF10. LSQB answers with one number, the count of matches, and all three engines gave the same one for every query they answered |

## BI 17, checked by value

Equal row counts cannot show a wrong value. So Engram's rows for BI 17 at SF3 were compared with PostgreSQL's one by one. Nine of the
ten are the same. The tenth is another person with the same count, 16: several people tie there, and the `LIMIT` keeps one of them.
Without the `LIMIT`, Engram's answer holds PostgreSQL's tenth row too. At SF10, eight of ten are the same, and the other two tie
with the last.

## What these numbers do not say

- **They are not 0.3.2's.** They are of a build two days older, and most of them of a store that 0.3.2 would have merged. The benchmark of the released
  version comes with 0.3.3.
- **Neo4j is the Community edition.** Its Enterprise parallel runtime was not measured, nor its Graph Data Science library.
- **PostgreSQL ran LDBC's own SQL**, with the indexes and prepared tables that LDBC's scripts create.
- **Graphalytics, SF30 and SF100 of SNB, and other graph databases** are not in this run.

## Fair use and attribution

This is not an LDBC Benchmark. This is not an implementation of an LDBC Benchmark. These are not LDBC Benchmark Results.

The workloads on this page are derived from benchmarks of the Linked Data Benchmark Council (LDBC): the Social Network Benchmark's Interactive and Business Intelligence workloads, FinBench, and LSQB. They were run with this project's own harness, time limits and rules, and nothing was audited; in SNB and FinBench the parameters were derived by this project from the data, not taken from LDBC's curated parameter sets. How each family varies from the standard:

| family | how the work varies from the standard |
|---|---|
| LSQB | LSQB is not one of LDBC's four benchmarks and provides no auditing guidelines; an LSQB number can never be an LDBC Benchmark Result, on two independent grounds |
| SNB Interactive | read half only; no update stream, no driver, no TCR, no 95%-on-time gate, no ACID suite, no recovery test; per-query latency reported, not ops/s |
| SNB Business Intelligence | read half only; no write batches, therefore no `power@SF` and no `throughput@SF`; power-batch sequencing not reproduced |
| FinBench | read half only; no write or read-write operations; no ops/s; the truncation tie-break is an Engram extension the specification does not define |

**Attribution.** The benchmark specifications, query texts and data generators these workloads start from are the work of the Linked Data Benchmark Council (<https://ldbcouncil.org>). LDBC's benchmark specifications are licensed under the Creative Commons Attribution 4.0 International licence ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)). LDBC has not reviewed or endorsed these measurements.

Neo4j is a trademark or registered trademark of Neo4j, Inc. Neo4j, Inc. has no part in this comparison.
