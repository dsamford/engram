# What a statement costs in-process, against the same statement over Bolt

A program can run statements through the embedded library or send them to a server over
Bolt. This page measures both paths against one database, so that you can judge what
embedding saves. In short:

- **A small read gains most.** On the Windows host `RETURN 1` takes 10.1 µs in-process and
  145.6 µs over Bolt, with one client.
- **The gain shrinks as the statement does more**, because what embedding removes is a
  fixed cost for each statement. At eight clients a write takes as long on either path.
- **A durable write is bound by the disk** on either path.

The library's session is the server's session: an in-process statement runs through the same
state machine, on the same worker threads, as one a driver sends. It does not pay for the
socket, or for encoding and decoding every record. It pays instead for a hand-off to an
engine thread and back.

These are one workstation's figures. Do not compare them with
[the three-engine comparison](./three-engines-sf3-sf10.md).

## The instrument

[`libfloor`](../development/benchmarking-tools.md#libfloor) opens one database in its own
process, through the library. It seeds 10,000 `Person` nodes on an indexed `id` and 50,000
`KNOWS` relationships, and serves the database over Bolt on loopback from the same process.
Five statements run through two arms:

| arm | path |
|---|---|
| `bolt` | `engram_bolt::client::Client` over a loopback socket, in plaintext and without authentication |
| `embedded` | `engram::Session`, in-process |

| shape | statement |
|---|---|
| `return-1` | `RETURN 1` |
| `return-param` | three constants returned as one row |
| `point-read` | a `Person` found by its indexed `id`, two properties returned |
| `one-hop` | that person's `KNOWS` neighbours, `LIMIT 25` |
| `node-create` | a write: the person matched, a node created and joined to it |

Both arms share the store, the workers, the statement cache, the allocator and the build. A
connection or session is made before the clock starts, and both arms consume every row. The
engine runs `max(clients, 2)` workers.

**Rounds are interleaved** (bolt, embedded, bolt, ...), so a drift in the machine lands on
both arms. A figure is the median of the rounds, with their range. Two arms are called
different, "separated", only when their ranges do not overlap. Unless a table says otherwise,
a run is five rounds of two seconds for each shape and arm (`--rounds 5 --secs 2`).

**A round is quoted only if its arm ran.** An embedded round must have taken exactly as many
results in-process as it counted statements, and a Bolt round none. A round that fails either,
or that saw an error, is not quoted, and the run exits non-zero. Every run below exited 0.

**Two more counters show which setting a run had:**

- *The hand-off.* The instrument counts replies found by spinning and replies found by
  parking. With the spin off none may be found by spinning, and with it on some must be. It
  also prints where the workers' turns came from, without checking it.
- *The growth report.* It counts reads of the process's memory: none for `off`, at least two
  a statement for `exact`, and for `gated` more than none and no more than one a statement
  plus one per hundred milliseconds. On a platform where the server reads no memory figure,
  any read is refused.

**Where the figures come from.** They are copied from the instrument's raw output of
2026-10-07, on library revision 317 (the 0.3.0 candidate). The exception is the growth report
[on Windows](#on-windows), measured on 2026-10-19. The raw output is kept with the engineering
record and is not in the published tree.

## The settings a figure depends on

**The hand-off spin.** A caller queues a statement and waits for the reply. Parking and waking
a thread costs more than a small statement. So a worker whose turn served an in-process session
looks for its next turn a bounded number of times before it parks, and the waiting caller does
the same. `Options::handoff_spin` sets the number: 4,000 looks by default, and `0` parks at
once. No more than half the cores' worth of callers and workers spin at once, and a session made
ready goes back to the worker that served it last
([Concurrency](../architecture/concurrency-scheduling.md#in-process-sessions-and-the-hand-off)). Figures
are labelled **spin on** (4,000) or **spin off** (0).

**The statement growth report.** A statement that grows the process's memory by 32 MiB or more
names itself in the log. The report has three forms, for the server and the library alike
(`--statement-growth-report`; the settings `statement_growth_report` and
`statement_growth_exact`):

| form | what it reads |
|---|---|
| `gated`, the default | a statement starts from a shared sample of the process's memory at most 100 ms old, and the memory is read again only after a statement that ran a millisecond or more |
| `exact` | the process's memory before and after every statement: two reads a statement |
| `off` | nothing |

It reads the figure the server's memory ceiling is held to: the resident set on Linux, the
private commit on Windows, the physical footprint on macOS. The build most of this page
measured, revision 317, read the resident set on Linux only, and nothing on Windows under any
of the three forms. So the Windows figures do not depend on this setting, except those under
[On Windows](#on-windows).

## The hosts

One machine: an AMD Ryzen 9 9950X3D (16 cores, 32 threads), rustc 1.95.0, the
release profile, the system allocator.

- **Windows 11**, natively.
- **Linux**: Ubuntu under WSL2 on the same machine, kernel 6.18. It is a
  virtual machine, so its absolute figures are a hypervisor's and not a
  bare-metal host's; loopback Bolt in particular is slower there than on the
  Windows host.

**The machine was not quiet.** Other work could run on it at any time. The
arms are interleaved, so such load lands on both, and the ranges say whether it
mattered. The absolute figures are this machine's on that day and are not a
baseline.

## In-process against Bolt

Windows, spin on, in-memory store. Microseconds per statement, median; the
ratio is statements per second, in-process over Bolt.

| shape | bolt, 1 client | in-process, 1 client | ratio | bolt, 8 clients | in-process, 8 clients | ratio |
|---|---:|---:|---|---:|---:|---|
| return-1 | 145.6 | 10.1 | 14.47×, separated | 194.0 | 16.3 | 11.89×, separated |
| return-param | 152.3 | 18.1 | 8.43×, separated | 213.0 | 32.0 | 6.66×, separated |
| point-read | 203.7 | 35.6 | 5.72×, separated | 235.6 | 55.2 | 4.27×, separated |
| one-hop | 266.0 | 56.4 | 4.72×, separated | 288.0 | 89.1 | 3.23×, separated |
| node-create (write) | 291.7 | 91.8 | 3.18×, separated | 683.8 | 529.0 | 1.29×, ranges overlap |

Linux (WSL2), spin on, growth report `gated` (the default), in-memory store:

| shape | bolt, 1 client | in-process, 1 client | ratio | bolt, 8 clients | in-process, 8 clients | ratio |
|---|---:|---:|---|---:|---:|---|
| return-1 | 239.4 | 5.9 | 40.75×, separated | 300.8 | 11.8 | 25.46×, separated |
| return-param | 248.7 | 12.1 | 20.64×, separated | 320.9 | 61.5 | 5.21×, separated |
| point-read | 276.4 | 21.7 | 12.71×, separated | 377.9 | 126.3 | 2.99×, separated |
| one-hop | 318.7 | 38.0 | 8.39×, separated | 462.1 | 173.9 | 2.66×, separated |
| node-create (write) | 387.4 | 191.9 | 2.02×, separated | 833.6 | 878.3 | 0.95×, ranges overlap |

The ratio falls as the statement does more. The library removes a fixed cost for
each statement, and most of a write's time is the write itself. At eight clients
the write takes as long on either path, on both hosts.

The ratios are larger on the Linux host because its loopback is slower: `RETURN 1`
over Bolt takes 239.4 µs there against 145.6 µs on Windows at one
client. In-process, `RETURN 1` takes 10.1 µs on Windows and 5.9 µs
on Linux.

## The hand-off spin, on against off

In-memory store, in-process arm, microseconds per statement, median. Each
column is a run of its own: the two settings were not interleaved with each
other. A figure is bold where the two settings' ranges separate.

Windows:

| shape | 1 client, spin off | 1 client, spin on | 8 clients, spin off | 8 clients, spin on |
|---|---:|---:|---:|---:|
| return-1 | 37.3 | **10.1** | 42.0 | **16.3** |
| return-param | 52.3 | **18.1** | 59.1 | 32.0 |
| point-read | 86.9 | **35.6** | 84.4 | 55.2 |
| one-hop | 111.2 | **56.4** | 118.8 | 89.1 |
| node-create (write) | 176.2 | **91.8** | 461.9 | 529.0 |

Linux (WSL2), growth report `gated`:

| shape | 1 client, spin off | 1 client, spin on | 8 clients, spin off | 8 clients, spin on |
|---|---:|---:|---:|---:|
| return-1 | 112.0 | **5.9** | 200.0 | **11.8** |
| return-param | 140.2 | **12.1** | 242.6 | **61.5** |
| point-read | 177.3 | **21.7** | 337.8 | **126.3** |
| one-hop | 188.0 | **38.0** | 382.1 | **173.9** |
| node-create (write) | 240.3 | 191.9 | 1165.9 | 878.3 |

At one client the spin wins every shape on Windows, the write included, and
every read shape on Linux. At eight clients it wins every read shape on Linux;
on Windows only `RETURN 1` separates, and the other reads are faster with it on
but their ranges overlap. 

The counters agree with the labels. On Windows at one
client, 2,059,007 replies were found by spinning and 41,825 by parking
with the spin on, and 0 and 699,981 with it off. With it on,
2,098,326 of the workers' turns were handed to the worker that served the
session last while it spun, 265,984 while it was parked, 239,299 were
taken at once by the worker that had just ended the session's turn, and
34 were found in the queue by a spinning worker.

**The spin gains a writer nothing at eight clients.** The write shape's ranges
overlap with the spin on and off on both hosts: on Windows
15,122 (11,459–20,154) statements per second with
it on against 17,319 (13,728–18,951) with it
off. Eight callers and eight workers looking for messages take cores from
writers that contend on the same keys. If your program writes heavily at high
concurrency, measure `handoff_spin(0)`. The default is chosen for reads.

## The growth report, `gated`, `off` and `exact`

Linux (WSL2), spin on, in-memory store, in-process arm. Microseconds per
statement, median. Same binary, same database, the setting the only
difference; the settings were not interleaved with each other.

| shape | 1 client, `gated` | 1 client, `off` | 1 client, `exact` | 8 clients, `gated` | 8 clients, `off` | 8 clients, `exact` |
|---|---:|---:|---:|---:|---:|---:|
| return-1 | 5.9 | 6.1 | 23.9 | 11.8 | 15.2 | 48.1 |
| return-param | 12.1 | 11.3 | 30.5 | 61.5 | 60.1 | 95.9 |
| point-read | 21.7 | 22.2 | 43.9 | 126.3 | 102.8 | 259.6 |
| one-hop | 38.0 | 39.7 | 96.1 | 173.9 | 124.1 | 282.5 |
| node-create (write) | 191.9 | 214.4 | 227.4 | 878.3 | 910.5 | 1113.0 |

**These runs show no cost for the default:** `gated` and `off` do not
separate on any shape at either client count. `exact` is slower than both on
every read shape at both counts, except `return-param` at eight clients, where
it does not separate from `off`; the write does not separate under any form.
The counter shows which form a run had: `off`, no read of the resident set;
`gated`, 1,254 reads over 3,506,752 statements at one client and 10,205 over
10,280,008 at eight; `exact`, 2,583,488 over 1,291,744 and 7,774,112 over 3,887,056, two
a statement.

`exact` costs the Bolt path too. The Bolt arm of the same runs shares the
database's setting:

| `RETURN 1` over Bolt, statements/s | `gated` | `off` | `exact` |
|---|---:|---:|---:|
| 1 client | 4,177 (4,105–4,284) | 4,174 (4,116–4,520) | 3,566 (3,461–3,711) |
| 8 clients | 26,592 (26,160–29,003) | 24,942 (22,139–27,543) | 22,792 (22,106–23,822) |

At one client `exact` separates from both others. At eight it separates from
`gated` and overlaps `off`'s wider range. On this host, a virtual machine, reading
the resident set around every statement costs callers time. That is why `exact` is
a diagnostic and not the default.

### On Windows

The report reads the private commit on Windows, so there too the three forms
are three paths. One build of 2026-10-19, run on the Windows host: spin on,
in-memory store, 1,000 `Person` nodes, five rounds of two seconds. Each form
ran three times at each client count, in an order that rotated so that each
ran first, second and last once. In-process arm, microseconds per statement;
each cell is the three runs' medians in the order they ran.

| shape | 1 client, `gated` | 1 client, `off` | 1 client, `exact` | 8 clients, `gated` | 8 clients, `off` | 8 clients, `exact` |
|---|---|---|---|---|---|---|
| return-1 | 8.5 / 5.8 / 5.8 | 8.3 / 6.9 / 5.4 | 7.4 / 5.8 / 6.3 | 10.8 / 11.3 / 11.1 | 10.4 / 10.3 / 11.8 | 11.3 / 12.3 / 11.1 |
| return-param | 12.7 / 8.6 / 7.8 | 9.3 / 8.3 / 7.7 | 10.0 / 7.8 / 8.1 | 15.6 / 15.0 / 14.5 | 13.8 / 14.7 / 14.7 | 16.2 / 15.7 / 16.2 |
| point-read | 25.1 / 16.8 / 16.3 | 19.2 / 15.8 / 16.2 | 20.8 / 16.1 / 15.6 | 28.2 / 28.2 / 28.8 | 26.1 / 27.1 / 27.0 | 28.0 / 30.1 / 30.7 |
| one-hop | 52.3 / 36.5 / 33.7 | 39.8 / 32.5 / 34.4 | 40.6 / 34.6 / 40.7 | 56.4 / 62.3 / 63.2 | 52.7 / 52.8 / 56.3 | 59.1 / 60.4 / 63.6 |
| node-create (write) | 85.5 / 55.4 / 51.8 | 62.0 / 53.7 / 55.9 | 61.7 / 58.3 / 62.6 | 287.4 / 314.2 / 352.2 | 340.8 / 347.1 / 338.5 | 332.2 / 340.5 / 375.0 |

The host was busier than on 2026-10-07: other programs' builds and a
benchmark ran beside most of these runs, and one form's figures moved by up to
a third from one run to the next. At eight clients `gated` separated from
`off` in none of the five shapes in any run, either way, though its median was
the slower in 11 of the 15; `exact` separated slower in 4 of the 15. At one
client `gated` separated slower four times, three of them in its first run,
beside a benchmark that slowed its Bolt figures as much, and faster once. The
counter proves each form: `gated` read the private commit about ten times a
second, `exact` twice a statement, `off` never. What the gate itself does to
a statement shorter than a millisecond, two reads of a clock, was timed apart
on the same host at 57 to 60 nanoseconds, a hundredth of the shortest statement
here, so the lean of the eight-client medians is not the gate's; what it is,
if it is there at all, is not known.

## Durable writes are the disk's, on either path

On a durable store (`Options::durable`, spin on, growth report `gated`) the
write is bound by the `fsync`. Statements per second, median and range:

| node-create, durable | bolt | in-process | |
|---|---:|---:|---|
| Windows, 1 client | 508 (484–526) | 555 (540–562) | separated |
| Windows, 8 clients | 2,408 (2,393–2,536) | 2,403 (2,297–2,436) | ranges overlap |
| Linux, 1 client | 204 (90–230) | 194 (105–246) | ranges overlap |
| Linux, 8 clients | 1,149 (793–1,214) | 1,142 (563–1,243) | ranges overlap |

This shows three things:

- **The `fsync` decides the time** on both paths, on the Linux host at both client
  counts and on the Windows host at eight. At one client on Windows the in-process
  arm is ahead by 9%, the wire's share of a write of about two milliseconds.
- **An in-process commit is not acknowledged early.** It waits for the same `fsync`
  a Bolt commit waits for.
- **In-process commits share the group commit.** Eight callers get 4.3 times one
caller's throughput on the Windows host and 5.9 times on the Linux
host, which is several commits per sync, as over Bolt.

## What was not measured

- **musl.** Both hosts here are glibc or MSVC. On a static musl build the
  instrument installs mimalloc, as the server binary does; a program that
  embeds Engram and does not gets musl's allocator, and that arm has not been
  measured.
- **Bare-metal Linux.** The Linux figures are from a virtual machine.
- **A quiet machine**, and more than five rounds.
- **The C ABI arm.** It adds an encode of each row to the in-process path.
- **Latency percentiles.** These are throughput medians; a spin trades tail
  latency under oversubscription for the median, and that tail is not here.
- **More callers than cores**, where spinning callers would take cores from
  workers.

## In the source

| What | Where |
|---|---|
| the instrument | [`crates/engram-bench/src/bin/libfloor.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bench/src/bin/libfloor.rs) |
| the hand-off, `DEFAULT_HANDOFF_SPIN` | [`crates/engram-server/src/control.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-server/src/control.rs) |
| the growth report, `GROWTH_PROBE_AFTER_MICROS`, `GROWTH_BASELINE_MAX_AGE_MICROS` | [`crates/engram-bolt/src/server.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-bolt/src/server.rs) |
| an in-process session | [`crates/engram/src/session.rs`](https://github.com/dsamford/engram/blob/main/crates/engram/src/session.rs) |

## Next

- [Embedding Engram](../embedding/overview.md)
