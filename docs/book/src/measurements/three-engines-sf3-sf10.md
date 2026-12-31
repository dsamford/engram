# Three engines at SF3 and SF10

> **These figures are from a build made before 0.3.2**, taken on 28 and 29 December 2026. Later changes are not in them, and
> **0.3.2 itself has not been fully benchmarked.** First runs, with other settings, show several Interactive queries much faster,
> and some slower: BI 14, IC14 and others by 10 to 30%, and writing with 64 clients to the same few nodes by up to a third. The full comparison comes with 0.3.3.
>
> **Two defaults made Engram slow, in 0.3.1 as well, and both have changed.** A store that was loaded and then only read kept all
> the pieces its load left. Now it is merged in the background. And cached columns were read again after every commit. Now they
> stay. BI 17 at SF10 takes about 100 s on a merged store. On one with 113 pieces it did not finish in 15 minutes. While another
> client writes, FinBench's tcr1 and tcr2 at SF1 take about 100 and 12 ms, where they took about 500 and 420.

> This is not an LDBC Benchmark. This is not an implementation of an LDBC Benchmark. These are not LDBC Benchmark Results.
> The workloads are derived from LDBC's published query texts and data generators, and were run with this project's own harness,
> parameters and rules, without an audit.

## The standing

| family | size | answered (Engram / Neo4j / PostgreSQL) | Engram against Neo4j | Engram against PostgreSQL |
|---|---|---|---|---|
| SNB Interactive | SF3 | 21 / 21 / 21 of 21 | faster on 12 of 20 (typically 1.9×) | faster on 8 of 20 (typically 1.8×) |
| SNB Interactive | SF10 | 21 / 21 / 21 of 21 | faster on 13 of 20 (typically 1.8×) | faster on 14 of 20 (typically 2.3×) |
| SNB Business Intelligence | SF3 | 28 / 20 / 28 of 28 | faster on 18 of 20 (typically 4.9×) | faster on 14 of 22 (typically 1.6×) |
| SNB Business Intelligence | SF10 | 28 / 17 / 28 of 28 | faster on 16 of 17 (typically 4.4×) | faster on 12 of 22 (typically 1.1×) |
| LSQB | SF3 | 9 / 9 / 9 of 9 | faster on 9 of 9 (typically 54.7×) | faster on 9 of 9 (typically 7.3×) |
| LSQB | SF10 | 9 / 8 / 9 of 9 | faster on 8 of 8 (typically 39.7×) | faster on 9 of 9 (typically 6.9×) |
| FinBench | SF1 | 12 / 12 / 11 of 12 | faster on 8 of 12 (typically 1.9×) | faster on 8 of 11 (typically 2.0×) |
| FinBench | SF10 | 12 / 12 / 11 of 12 | faster on 7 of 12 (typically 1.3×) | faster on 5 of 11 (typically **0.8×**) |

A query counts as faster only if Engram's slowest counted pass beats the other engine's fastest one by 3% or more. The rest are
slower or level. "Typically" is the
geometric mean of the other engine's time over Engram's: under 1×, Engram is the slower one. IC9 is not counted: see note ⁴.

### Where Engram loses

- **The heavy BI queries, to PostgreSQL.** BI 8: 0.3 s against 5 s at SF3, and 0.8 s against 36 to 55 s at SF10. BI 17: 3 s against 29 s, and 17 s
  against 351 s. Also BI 9, 11, 12 and 15, and BI 16 at SF10.
- **BI 17 at SF3, to Neo4j** (25 s against 29 s), and BI 5 at both sizes.
- **Several Interactive queries, to PostgreSQL,** among them IC3, IC5, IC6 and IC11 at both sizes, and IC2, IC7, IC10 and IC12
  at SF3. At SF3 IC6 takes it 95 ms, and
  Engram 764. IC5: 2.2 s against 7.6 s.
- **Some Interactive queries, to Neo4j:** IC5, IC7, IS2 and IS3 at both sizes, IC2 by a little, and IC12 at SF10.
- **FinBench's transfer paths** (tcr1, tcr2, tcr5), to both. tcr1 at SF10: 591 ms against 61 and 42.
- **Writes with many clients.** At 64 clients and both sizes, PostgreSQL is ahead on six of the ten load profiles, mostly by two to four times, and Neo4j on
  seven: every one that writes, but for many clients on one record.
- **Large batches of keys**, to both, from 100 keys up.
- **Loading.** SF3 took 66 minutes over the network protocol. Neo4j's offline import took 2 minutes, PostgreSQL's COPY 8.

### Where Engram wins

- **Pattern counting (LSQB):** fastest on all nine queries at both sizes.
- **Most of BI against Neo4j,** and the scans and groupings against PostgreSQL (BI 1, 2, 3, 13, 14, and 10).
- **Short lookups by key** (IS1, IS4, IS5, IS6): under half a millisecond.
- **Reads with many clients,** and many clients writing to one record.

## SNB Interactive

| query | Engram SF3 | Neo4j SF3 | PostgreSQL SF3 | Engram SF10 | Neo4j SF10 | PostgreSQL SF10 |
|---|---:|---:|---:|---:|---:|---:|
| IC1 | **7.4** (6.8 to 76.3) | 20.6 | 49.1 | **12.0** | 47.4 | 151 (140 to 671) |
| IC2 | 606 | 571 | **467** | 1,076 | 1,118 | **1,065** |
| IC3 | 2,300 | 8,329 | **1,235** | 5,311 | 27,362 | **3,425** |
| IC4 | **199** | 472 | 3,279 | **301** | 840 | 965 (927 to 4,171) |
| IC5 ⁴ | 7,570 | 7,106 | **2,162** | 25,384 | 23,120 | **10,532** (5,053 to 11,520) |
| IC6 | 764 | 4,522 | **94.6** | 2,839 | 14,658 | **265** |
| IC7 | 94.2 | **23.0** | 37.2 | 52.3 | **12.7** | 72.8 |
| IC8 | **7.6** | 13.8 | 28.9 | **5.6** | 7.2 | 26.1 |
| IC9 ⁴ | **13.3** (12.9 to 86.4) | 8,375 | 486 | **25.5** | 27,502 | 1,601 |
| IC10 | 1,248 | 2,114 | **1,107** | **2,705** | 4,597 | 3,615 |
| IC11 | 47.6 | 105 | **44.7** | 126 | 203 | **79.1** |
| IC12 | 2,556 | 4,243 | **1,075** | 4,346 | **2,812** | 4,481 |
| IC13 | **1.2** | 2.8 | 99.6 | **1.4** | 3.3 | 167 |
| IC14 | **833** | 1,144 | 2,429 | **858** | 1,257 | 3,451 |
| IS1 | **0.41** | 2.5 | 1.3 | **0.36** | 2.1 | 1.4 |
| IS2 | 30.3 (28.9 to 75.1) | **9.5** | 25.8 | 12.5 | **4.6** | 16.3 |
| IS3 | 9.2 | **6.8** | 8.2 | 13.0 | **8.3** | 16.7 |
| IS4 | **0.29** | 1.7 (0.99 to 2.4) | 1.5 | **0.25** | 1.2 | 1.3 |
| IS5 | **0.27** | 2.9 (1.7 to 4.1) | 1.9 | **0.23** | 1.0 | 1.7 |
| IS6 | **0.35** | 1.5 (0.95 to 2.1) | 2.5 | **0.31** | 1.1 | 2.6 |
| IS7 | 2.4 | **1.7** (1.2 to 2.1) | 2.9 | **1.1** | 1.7 | 3.2 |

Milliseconds. The lowest median of a row and size is in bold; a bold figure can still count as slower above, when one of its passes was slow.
⁴ Engram answers IC5 and IC9 by a plan that a small change to the query's text can lose. IC9 is therefore not counted as a win.
IC7 and IC10 ran on both graph engines over a copy of the data that stores dates as milliseconds, because LDBC's text does arithmetic on them.

## SNB Business Intelligence

| query | Engram SF3 | Neo4j SF3 | PostgreSQL SF3 | Engram SF10 | Neo4j SF10 | PostgreSQL SF10 |
|---|---:|---:|---:|---:|---:|---:|
| bi1 | **825** | 2,538 | 1,566 | **2,787** | 8,862 | 8,281 |
| bi2a | **494** | 6,005 | 9,410 | **1,806** | 26,134 | 31,858 |
| bi2b | **492** | 5,982 | 9,009 | **1,836** | 26,459 | 32,341 |
| bi3 | **382** | 1,586 | 2,561 | **1,631** | 4,410 | 8,927 |
| bi4 | **6,867** | 10,041 | 73.2 ³ | **23,510** | 42,117 | 217 ³ |
| bi5 | 71.2 | **27.9** | 951 | 296 | **129** | 5,343 |
| bi6 | **2,574** | 13,758 | 53.6 ³ | **15,682** | 88,241 | 203 ³ |
| bi7 | **19.8** | 32.6 | 76.0 | **55.2** | 122 | 249 |
| bi8a | 5,078 | 367,638 | **309** | 55,233 (34,844 to 75,622) | timed out | **830** |
| bi8b | 4,964 | 366,198 | **300** | 35,795 | timed out | **873** |
| bi9 | 6,925 | 16,695 | **4,757** | 23,458 | 56,572 | **7,287** |
| bi10a | **1,121** | no figure ¹ | 21,903 | **5,436** | no figure ¹ | 91,478 |
| bi10b | **992** | no figure ¹ | 21,953 | **5,087** | no figure ¹ | 84,811 |
| bi11 | 3,740 | 5,707 | **686** | 20,644 | 31,982 | **4,380** |
| bi12 | 2,701 | 21,114 | **377** | 9,376 | 77,068 | **1,154** |
| bi13 | **643** | 1,127 | 3,668 | **2,616** | 4,593 | 13,750 |
| bi14a | **5,033** | 162,469 | 11,619 | **21,452** | 624,227 | 43,615 |
| bi14b | **5,029** | 163,365 | 11,512 | **18,551** | 609,089 | 44,243 |
| bi15a | 14,607 | no figure ¹ | **4,920** | 49,221 | no figure ¹ | **15,611** |
| bi15b | 14,653 | no figure ¹ | **4,931** | 49,858 | no figure ¹ | **15,494** |
| bi16a | **97.5** | 376 | 144 | 1,249 | 12,023 | **356** |
| bi16b | **81.9** | 374 | 144 | 1,170 | 11,642 | **357** |
| bi17 | 29,086 | 25,417 | **3,121** | 350,773 | out of memory | **16,963** |
| bi18 | **77.5** | 130 | 368 | **5.5** | 6.3 | 11.5 |
| bi19a | 3,898 | no figure ¹ | 68.5 ³ | 77,458 | no figure ¹ | 60.0 ³ (59.6 to 436) |
| bi19b | 3,362 | no figure ¹ | 69.4 ³ | 74,698 | no figure ¹ | 62.2 ³ (59.5 to 439) |
| bi20a | 89.6 | no figure ¹ | 21.3 ³ | 603 | no figure ¹ | 177 ³ |
| bi20b | 56.4 | no figure ¹ | 21.9 ³ | 430 | no figure ¹ | 176 ³ |

Milliseconds. ¹ No Neo4j figure. LDBC's text for BI 15, 19 and 20 needs the Neo4j Graph Data Science library. The licence that comes with that library does
not grant a published comparison, so it was not used. BI 10 needs the APOC library, which this run did not use. Engram runs its own text for these four,
which calls its built-in procedures. ³ PostgreSQL reads a table that LDBC's scripts build before the timer starts: shown, not compared, and never bold.
Neo4j's BI 4 at SF3 is from two starts that ran that query alone. Inside the full family it took 37 s, and the cause is not known.

## LSQB

| query | Engram SF3 | Neo4j SF3 | PostgreSQL SF3 | Engram SF10 | Neo4j SF10 | PostgreSQL SF10 |
|---|---:|---:|---:|---:|---:|---:|
| q1 | **2,588** | 33,068 | 5,680 | **9,030** | 113,394 | 18,321 |
| q2 | **298** (277 to 621) | 6,916 | 1,710 | **917** | 18,129 | 5,318 |
| q3 | **471** | 126,300 | 7,837 | **2,455** | out of memory | 47,621 |
| q4 | **1,232** | 37,357 | 2,859 | **4,449** | 129,639 | 10,067 |
| q5 | **1,317** | 35,601 | 2,282 | **5,111** | 115,680 | 6,795 |
| q6 | **508** | 151,870 | 25,254 | **2,351** | 605,250 | 106,226 |
| q7 | **1,839** | 40,726 | 5,606 | **7,023** | 139,108 | 18,548 |
| q8 | **1,326** | 64,510 | 4,033 | **5,210** | 212,569 | 12,775 |
| q9 | **1,244** | 261,630 | 193,213 | **5,515** | 1,000,465 | 964,469 |

Milliseconds. Neo4j's q3 at SF10 ran out of its memory for one transaction.

## FinBench

| query | Engram SF1 | Neo4j SF1 | PostgreSQL SF1 | Engram SF10 | Neo4j SF10 | PostgreSQL SF10 |
|---|---:|---:|---:|---:|---:|---:|
| tcr1 | 70.0 | **14.0** | 32.3 (8.9 to 34.0) | 591 | 61.1 | **41.8** |
| tcr2 | 7.7 | 5.6 | **4.0** | 59.5 | 11.2 (8.9 to 13.6) | **6.7** |
| tcr3 | **0.31** | 3.4 | timed out | **0.49** | 15.2 | timed out |
| tcr4 | **1.0** | 2.9 | 3.6 | **1.4** | 3.1 (2.1 to 4.1) | 2.5 |
| tcr5 | 12.1 | 5.5 | **3.5** | 34.6 | 5.9 | **3.8** |
| tcr6 | **2.6** | 4.9 | 4.2 | 4.2 | 4.6 | **4.1** |
| tcr7 | **1.7** | 4.5 | 3.6 | 3.7 | 3.3 | **2.5** |
| tcr8 | 55.4 | **41.2** | 1,229 | **2,758** | 3,571 | 12,157 |
| tcr9 | **2.2** | 4.4 | 3.7 | 3.6 | 4.9 | **3.1** |
| tcr10 | **0.96** | 4.1 | 1.7 | **1.4** | 4.4 | 2.0 |
| tcr11 | **0.31** | 1.9 | 2.0 | **0.37** | 2.0 (1.6 to 2.4) | 2.1 |
| tcr12 | **0.45** | 2.1 | 2.4 | **0.48** | 2.2 | 2.2 |

Milliseconds. PostgreSQL's tcr3 reached its 15 minutes in every pass.

## Load: ten profiles at 1 to 64 clients

Operations a second, Engram / Neo4j / PostgreSQL. `*`: not a fair measure of that many clients. On unique-create Engram runs racing inserts of one value one at a
time, and on rel-hub at SF10 the first half of the 32-client level was still warming up.

**SF3**

| profile | 1 client | 8 clients | 32 clients | 64 clients |
|---|---:|---:|---:|---:|
| read-only | 406 / 143 / 212 | 2,726 / 1,062 / 1,210 | 7,360 / 3,109 / 1,500 | 7,602 / 3,408 / 1,450 |
| read-heavy | 340 / 139 / 212 | 2,001 / 1,075 / 1,224 | 4,907 / 3,179 / 1,561 | 6,261 / 3,547 / 1,529 |
| balanced | 279 / 143 / 278 | 1,114 / 1,151 / 1,610 | 3,244 / 3,773 / 3,073 | 4,952 / 5,133 / 2,918 |
| write-heavy | 241 / 206 / 372 | 1,193 / 1,280 / 1,617 | 3,595 / 4,246 / 6,846 | 3,407 / 6,650 / 12,587 |
| write-only | 276 / 234 / 418 | 1,197 / 1,425 / 1,722 | 3,274 / 4,467 / 6,559 | 3,249 / 5,795 / 12,793 |
| contention | 259 / 179 / 270 | 1,095 / 635 / 895 | 3,512 / 695 / 810 | 7,466 / 713 / 744 |
| rel-create | 231 / 240 / 460 | 813 / 1,568 / 1,917 | 3,972 / 4,956 / 7,051 | 5,491 / 6,625 / 13,354 |
| rel-hub | 128 / 245 / 418 | 882 / 1,385 / 1,855 | 4,098 / 4,993 / 6,518 | 6,308 / 6,490 / 14,024 |
| unique-create | 272 / 320 / 442 | 284 / 331 / 445 | 230* / 314 / 369 | 221* / 288 / 337 |
| delete-churn | 226 / 256 / 486 | 1,485 / 1,480 / 1,894 | 4,408 / 4,807 / 7,287 | 4,091 / 8,058 / 13,078 |
**SF10**

| profile | 1 client | 8 clients | 32 clients | 64 clients |
|---|---:|---:|---:|---:|
| read-only | 202 / 78 / 114 | 1,403 / 633 / 666 | 3,511 / 2,066 / 837 | 3,586 / 2,180 / 825 |
| read-heavy | 173 / 84 / 127 | 1,018 / 661 / 701 | 2,702 / 2,042 / 879 | 3,265 / 2,226 / 859 |
| balanced | 145 / 122 / 164 | 727 / 849 / 1,030 | 2,194 / 2,615 / 1,586 | 3,291 / 3,488 / 1,573 |
| write-heavy | 181 / 198 / 346 | 834 / 1,267 / 1,607 | 3,126 / 3,914 / 6,111 | 2,984 / 6,418 / 10,908 |
| write-only | 246 / 176 / 388 | 842 / 1,241 / 1,712 | 3,075 / 3,754 / 6,525 | 3,303 / 6,362 / 12,622 |
| contention | 165 / 124 / 184 | 784 / 652 / 804 | 2,755 / 635 / 755 | 4,629 / 662 / 753 |
| rel-create | 190 / 244 / 454 | 952 / 1,423 / 1,890 | 3,339 / 4,887 / 7,238 | 5,638 / 7,351 / 14,128 |
| rel-hub | 189 / 220 / 448 | 956 / 1,331 / 1,818 | 3,912* / 4,415 / 7,204 | 6,498 / 6,869 / 13,854 |
| unique-create | 239 / 300 / 411 | 228 / 340 / 451 | 234* / 328 / 377 | 210* / 313 / 333 |
| delete-churn | 190 / 241 / 363 | 1,412 / 1,327 / 1,722 | 3,705 / 4,570 / 6,563 | 3,876 / 7,604 / 12,755 |

- Every check of stored data after Engram's runs passed: no lost end of a relationship, no duplicate of a unique value.
- **Engram stood still for seconds in two levels at SF3:** rel-create with 8 clients and rel-hub with one. The harness marks both as failed for that, and the averages
  above include the standstill.
- Each figure is one run; write-heavy at SF10 is the median of three on every engine.

## Batches of keys

Reading many nodes by their keys in one statement, nothing else running. Median, ms.

| keys | Engram SF3 | Neo4j SF3 | PostgreSQL SF3 | Engram SF10 | Neo4j SF10 | PostgreSQL SF10 |
|--:|--:|--:|--:|--:|--:|--:|
| 1 | 0.10 | 1.3 | **0.08** | **0.10** | 1.3 | 0.10 |
| 10 | 0.16 | 0.59 | **0.10** | 0.19 | 0.62 | **0.10** |
| 100 | 0.98 | 0.74 | **0.20** | 1.3 | 0.76 | **0.21** |
| 1,000 | 10.3 | 3.3 | **1.4** | 12.3 | 3.4 | **1.5** |
| 10,000 | 136 | 45.6 | **17.0** | 170 | 55.0 | **20.5** |

Engram and Neo4j: 200 repeats of the first of three spellings. PostgreSQL: 20 repeats after an uncounted one, timed by its own
client.

## How the numbers were taken

| | |
|---|---|
| Machines | Two dedicated cloud servers of one type (48 cores, 192 GB). All of Engram and PostgreSQL ran on the first, and Neo4j's SF3, FinBench SF1 and load profiles. Neo4j's BI and LSQB at SF10 ran on the second, its Interactive and FinBench at SF10 once on each. Whether the two are equally fast was not measured |
| Dates | Neo4j and PostgreSQL from 23 to 25 December 2026, Engram on 28 and 29 December |
| Containers | Each engine alone, limited to **40 CPUs and 140 GiB**, with its data on a network volume |
| Versions | Engram: a build of 28 December, before 0.3.2. Neo4j **5.26.31 Community**. PostgreSQL **17.11** |
| Data | SNB from LDBC's generator: SF3 has 9.28 M nodes and 52.7 M relationships, SF10 30.0 M and 176.6 M. The same data in every engine. FinBench's data comes from this project's own generator |
| State of the stores | Engram: loaded over the network, restarted, its indexes ready. Neo4j: imported offline, restarted. PostgreSQL: loaded, vacuumed and analysed |
| Cache | The same for each engine: 32 GiB for SNB, load and LSQB at SF10; 8 GiB for LSQB at SF3 and FinBench. On top of it, Engram has its adjacency tables and a cache of property columns: 8 GiB for SNB, load and batches, and that build's default, 1 GiB, for LSQB and FinBench. Neo4j has a 31 GiB heap, PostgreSQL 256 MB for each sort |
| Threads | Engram and PostgreSQL may use 40 cores for one query. Neo4j Community runs a query on one thread, as that edition ships |
| Engram's settings | Every start: `--prop-column-restamp --seal-after 1000000 --compact-after 512 --compact-every 14400`, and 40 workers. SNB, load and batches: `--paged-cache-mb 32768 --prop-column-budget-mb 8192`. LSQB: `--paged-cache-mb 8192` at SF3 and `32768` at SF10. FinBench: `--paged-cache-mb 8192 --expand-truncation` |
| Time limits | Interactive, FinBench and BI 15 minutes, LSQB 30. Engram had 40 for BI at SF10 and 10 for FinBench; its slowest single pass there, apart from BI 17, took 76 s |
| Passes | One uncounted pass first. A start's figure is the median of its counted passes, and the table shows the median of the starts. In brackets: the lowest and highest start, where they lie more than 1.5 times apart |
| Starts | Engram three at SF3 and SF1, two at SF10, one for LSQB at SF10. Neo4j two, but one for BI and LSQB at SF10. PostgreSQL three, one for LSQB |
| Security | Off on all three engines, and Engram's data was not encrypted |
| Answers | Every query answered by two engines gave the same number of rows. Against Neo4j the rows were also compared one by one and were all equal: 52 queries at SF3 and SF1, and 50 at SF10. Not compared with Neo4j: BI 17. LSQB answers with one number, the count of matches, and all three engines gave the same one for every query they answered. PostgreSQL's rows differ on some queries, mostly where rows tie at the `LIMIT` or where LDBC's SQL and Cypher ask different things |

## BI 17, checked by value

Equal row counts cannot show a wrong value. So Engram's rows for BI 17 at SF3 were compared with PostgreSQL's one by one. Nine of the
ten are the same. The tenth is another person with the same count, 16: several people tie there, and the `LIMIT` keeps one of them.
Without the `LIMIT`, Engram's answer holds PostgreSQL's tenth row too. At SF10, eight of ten are the same, and the other two tie
with the last.

## What these numbers do not say

- **They are not 0.3.2's.** The benchmark of the released version comes with 0.3.3.
- **They are not all better than those published with 0.3.0.** BI 17 and most of the write profiles are slower here. The earlier
  page was of another build, and of stores compacted beforehand. These stores are as a user loads them.
- **Neo4j is the Community edition.** Its Enterprise parallel runtime was not measured, nor its Graph Data Science library.
- **PostgreSQL ran LDBC's own SQL**, with the indexes and prepared tables that LDBC's scripts create.
- **Graphalytics, SF1, SF30 and SF100 of SNB, and other graph databases** are not in this run.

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
