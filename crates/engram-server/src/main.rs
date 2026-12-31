//! `engram-server` — a Bolt listener over one engine shard.
//!
//! # Durability
//!
//! With `--data-dir DIR` the store is WAL-backed: every acknowledged write is
//! `fsync`'d before the acknowledgement, and a restart replays the log. Without
//! it the store is in-memory and **a restart loses everything** — which is a
//! legitimate mode for tests and for comparison comparison runs, but is a
//! footgun as a silent default, so it is announced loudly at startup.
//!
//! The engine has had a durable WAL and eight recovery tests for a long time;
//! what did not exist was any way for an operator to reach it. `run_server`
//! already took a `make_store` closure, so this is the closure finally being
//! given something other than `Store::new()`.

#![forbid(unsafe_code)]

use std::net::TcpListener;
use std::path::PathBuf;

// Thread-caching allocator on musl: the multi-worker server would otherwise
// serialise concurrent allocation-heavy queries on the single-arena system
// allocator's lock (see this crate's Cargo.toml for the measurements). musl-only;
// native builds keep the system allocator the determinism baselines run on.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::command_line::Takes;
use engram_store::Store;
use engram_store::dirlock::DirLock;

const USAGE: &str = "\
engram-server — a Bolt-protocol graph database server

USAGE:
    engram-server [ADDR] [OPTIONS]
    engram-server audit verify DIR [--config FILE] [--data-dir DATA] [--beacons FILE]
    engram-server audit quarantine DIR [--config FILE] [--data-dir DATA] [--beacons FILE]
    engram-server keystore init --config FILE [--split K/N --share-dir DIR]
                                [--data-dir DATA] [--wal-dir LOG]
    engram-server keystore init --keystore FILE (--split K/N --share-dir DIR | --unlock SOURCE)
                                [--data-dir DATA] [--wal-dir LOG]
    engram-server keystore rotate-root --config FILE [--data-dir DATA] [--wal-dir LOG]
    engram-server keystore change-unlock --config FILE (--to split K/N --share-dir DIR | --to SOURCE)
                                [--data-dir DATA] [--wal-dir LOG]

ARGS:
    ADDR                    Listen address           [default: 127.0.0.1:7687]
                            (it must be the first argument)

OPTIONS:
        --config FILE       The configuration file (TOML): TLS and client
                            certificates, the namespaces served, and every
                            other security setting. Security settings are read
                            from the file only, never from flags. Without it the
                            server runs the secure defaults: plaintext refused
                            off loopback, only the default namespace served, an
                            audit trail kept beside the data directory.
    -d, --data-dir DIR      Store data durably in DIR. Without this the server
                            is in-memory and a restart loses everything.
        --paged-dir DIR     Serve paged from segment files in DIR (bigger than
                            RAM): sealed segments spill to disk, and
                            DIR/engram.wal fronts the unsealed tail, so every
                            acknowledged write is fsync'd before it is
                            acknowledged and replayed on open, exactly as under
                            --data-dir; a spill checkpoints the WAL behind the
                            segments it wrote. Mutually exclusive with
                            --data-dir (two layouts, one durability).
        --paged-cache-mb N  Block-cache budget for --paged-dir, MiB [default: a
                            quarter of the memory this process may use, or of
                            --memory-max-mb where that is lower, at most 4096]
        --wal-dir DIR       Keep --paged-dir's write-ahead log in DIR, apart
                            from its segments, so the log's sync, which every
                            commit waits on, does not wait behind the
                            segments' and sidecars' writes when DIR is on a
                            device of its own [default: beside the segments].
                            The paged directory records it: a start without
                            it, or with another DIR, is refused.
        --accept-lost-log   For one start: take --paged-dir's segments alone
                            when its log does not stand on the point they
                            were checkpointed at (another store's, a copy
                            from before or after, or none). Every write after
                            that point not in a segment is LOST; the log
                            found is set aside, and the start is recorded.
        --workers N         Engine worker threads    [default: one per CPU
                            available to the process]. Whichever worker is
                            idle serves the next session waiting; while more
                            than one tenant's realm is served, each realm's
                            sessions run on at most its share of them at once
                            (N-1 with two realms, less with more), so the long
                            statements of every tenant but one never hold
                            every worker.
                            (Sessions served at once; not the width of one
                            statement, which is --query-parallelism)
        --standby-workers N Standby engine workers [default: as many as
                            --workers]. While a turn has run 3 ms with a
                            session waiting and no worker idle, one is called
                            to the queue, and it stands down after a turn that
                            leaves nothing waiting; none while the memory
                            governor narrows. 0: none
        --query-parallelism N  Threads one statement may use. Below 2, every
                            statement runs on one thread. Overrides
                            ENGRAM_QUERY_PARALLELISM [default: that variable,
                            else every CPU available to the process, its
                            container's quota included]
        --auth-threads N    Threads that verify LOGON credentials, off the
                            engine workers [default: 2]. Requests to identity
                            providers are held to N-1 at once, and at least
                            one, so a provider that stops answering leaves a
                            thread for passwords and certificates. 0 verifies
                            on the engine workers: the A/B arm, never a
                            deployment
        --auth-queue N      LOGONs that may wait for an authentication thread
                            [default: 64]; one more is refused at once with a
                            transient error, never made to wait for room
        --max-connections N Concurrent connections   [default: 512]
        --resident-graphs N Graphs held open that no session is using, one
                            per coordinate; past it the least recently used
                            is dropped with its caches and reopened when next
                            named. A graph in use is never dropped. Under a
                            security configuration it is divided among the
                            tenants' realms served, at least one each, and a
                            realm drops only its own  [default: 1024]
        --row-budget N      Max rows one query may materialise, 0 = unlimited
                            [default: derived from the memory this process may
                            use, or from --memory-max-mb where that is lower:
                            ceiling / 4 / 96 B per row, clamped to 1M..4G.
                            Printed at startup. An explicit value wins and is
                            what a reproducible run should pin]
        --read-timeout-secs N  Close a connection that has sent nothing for N
                            seconds with nothing of its running, 0 = never.
                            A statement running keeps its connection open;
                            the statement timeout bounds it [default: 300]
        --adj-overlay-fold N  Overlay rows a repaired adjacency table may
                            carry before folding [default: 4096]. While a
                            table carries an overlay, every hop through it
                            pays a map lookup. 0 folds on every repair.
        --memory-max-mb N   Memory ceiling, on the memory the platform holds
                            against the process (the resident set on Linux,
                            the private commit on Windows, the physical
                            footprint on macOS). Above 90% of it new
                            statements are refused at once (Neo.TransientError.
                            General.MemoryPoolOutOfMemoryError, retry_after_ms
                            1000); below 80% they are admitted again.
                            0 disables the ceiling entirely, leaving the OOM
                            killer as the only limit. Default: the memory
                            this process may use: on Linux the cgroup limit
                            or MemTotal, whichever is lower; on Windows the
                            memory limit of the job the process is in directly
                            (Windows reports none of a job enclosing it), else
                            the physical memory; on macOS the physical memory
                            (hw.memsize). Printed at startup with its source.
                            A ceiling below the default also sizes the row,
                            adjacency and statement-cache budgets, so under
                            an enclosing job's lower limit name it here.
        --degree-table-after N  Direct adjacency probes tolerated in one
                            epoch before a table may be built [default: 1024].
                            The counter restarts on every relationship write
                            of any type, so under a write stream it may never
                            reach N and the table is never built. 0 builds on
                            the first probe, which exists for comparison.
        --no-algo-parallel  A graph algorithm runs its fixpoint on one thread
                            even where a query pool is installed (a query
                            parallelism of 2 or more). The scores are
                            bit-identical either way; the flag exists to
                            measure what the split costs.
        --no-trigram-indexes
                            `=~`, CONTAINS, STARTS WITH and ENDS WITH scan the
                            label instead of seeking a declared trigram index.
        --no-bm25           A BM25 fulltext index is answered by a scan rather
                            than by its term index. The scores are the same;
                            only the path differs.
        --no-bm25-by-default
                            A newly created fulltext index is stamped for
                            term-frequency scoring rather than BM25. Existing
                            indexes are unaffected either way.
        --fulltext-plain-words
                            Read a full-text query under Neo4j's names as
                            plain words, its signs only parting them, instead
                            of in the query language (AND, OR, NOT, +, -,
                            parentheses, title:x, phrases, lat*). Off by
                            default. For clients that hand over what people
                            type without escaping it.
        --no-property-seek  An anchored MATCH scans its label instead of
                            seeking a property range index. Exists for
                            comparison against the seek.
        --no-label-scoped-indexes  A property index covers the whole partition
                            rather than the label it is declared on.
        --no-lazy-stale-serve  A single-node reader that finds its adjacency
                            table stale repairs the whole change set instead
                            of asking whether its own node changed. Exists
                            for comparison.
        --no-sorted-distinct-ids  The distinct ids of a chunk's rows go
                            through a tree and are not charged, instead of
                            being gathered in one list, sorted and charged to
                            the statement. Exists for comparison.
        --no-writer-column-filter  A statement that writes reads every
                            member of a label its MATCH walks and leaves each
                            to its WHERE, instead of testing the members from
                            the label's property columns first. Exists for
                            comparison.
        --no-writer-clause-scan  A writing clause that joins a label to its
                            rows by an equality tests the label from its
                            columns once a row, instead of reading it once
                            and having each row look its members up. Exists
                            for comparison.
        --no-bound-end-seek  A hop whose one end its row binds, in a
                            transaction that can write, walks every
                            relationship of that node, instead of reading the
                            pairs of the nodes a seek names at its other end
                            where they are fewer. Exists for comparison.
        --no-undeclared-map-seek  A writing statement's start whose map
                            has several keys, none of them declared, walks
                            its label instead of seeking the undeclared
                            index of the key that names the fewest nodes.
                            Exists for comparison.
        --seal-wide-records-in-chunks  A node or relationship record wider
                            than 16 KiB is sealed at rest in chunks of 8 KiB,
                            its property directory in the first, as segment
                            files are written: a read of a few of its
                            properties opens the chunks that hold them, not
                            the record. Off by default. Every build from this
                            one reads such a record either way; a build from
                            before it does not, so turn it on once no build a
                            deployment may roll back to predates it.
        --no-hop-from-relationships  A hop whose start has no label and no
                            seek walks the labels its WHERE implies, or
                            every node, instead of the relationships of its
                            types where those are the smallest population.
                            Exists for comparison.
        --no-few-far-ends   A hop from a start its pattern leaves alone, to a
                            small label or to nodes a key of its WHERE names,
                            walks every relationship instead of beginning at
                            those nodes. Exists for comparison.
        --no-distinct-by-alias  A DISTINCT over a hop that is ordered by the
                            names of its items is answered a row at a time,
                            instead of in columns. Exists for comparison.
        --no-judged-by-batches  The nodes of a walk that no cached column was
                            lined up with are asked every condition one at a
                            time, instead of a batch at a time over the walk's
                            columns. Exists for comparison.
        --no-wait-by-price  A statement that could ask its conditions over
                            cached columns walks their label at once where a
                            commit publishes, instead of waiting for it as long
                            as the walk would take. Exists for comparison.
        --no-column-work-outside-lock  A cached property column is lined up
                            with its label's nodes, and one let go of is freed,
                            under the cache's lock, and every short read and
                            commit of the graph waits. Exists for comparison.
        --no-list-prelude   A list a statement's first clause collects, which
                            the rest reads only by IN, is made by the general
                            plan as it runs the whole, instead of first, with
                            the rest planned in columns over it. Exists for
                            comparison.
        --no-rel-seed-table-ask  A statement that reads every relationship
                            of named types reads the store's whole out side
                            for them unless a table of the types happens to
                            be held, instead of asking for that table.
                            Exists for comparison.
        --no-windowed-expansion  A fixed hop that reads only its adjacency
                            pushes a frame for every entry of it before it
                            completes one, instead of expanding an adjacency
                            of more than 4,096 entries a window at a time.
                            Exists for comparison.
        --no-bind-at-the-breaker  A stage binds everything its start is
                            read for at its seed, for every candidate,
                            instead of binding what only its breaker and the
                            stages after it read for the rows that reach the
                            breaker. Exists for comparison.
        --no-seed-filter-by-conjunct  A read's seed, and a start whose label
                            a MATCH walks, is filtered from the label's
                            columns by every conjunct of its WHERE over the
                            start or by none, instead of by the conjuncts the
                            column evaluator takes. Exists for comparison.
        --no-staged-conjuncts  A predicate judged from a label's property
                            columns has every conjunct evaluated over every
                            member, instead of each later conjunct only over
                            the members the earlier ones left. Exists for
                            comparison.
        --no-stage-conditions-early  The conditions of a later stage (MATCH ..
                            WITH .. MATCH ..) are asked after its last hop,
                            instead of as soon as the names they read are
                            bound. Exists for comparison.
        --no-adj-change-filter  Answer that per-node question under the change
                            log's lock instead of with one atomic load.
        --no-single-node-stale-walk  A reader whose node changed repairs the
                            table rather than reading its own node from the
                            store. Exists for comparison: the default pays the
                            node's degree instead of the size of the change
                            set, so this is the position to try on a
                            high-degree corpus.
        --single-flight-repair  Readers queue on the table's build guard so a
                            stale table is repaired once between them, instead
                            of each repairing it on its own thread. Off by
                            default: it removes duplicated repair work and
                            makes readers wait on one lock instead. Exists
                            for comparison, not as a setting.
        --no-column-in-lookup  A column of values tested with IN against a
                            constant list that is not all strings is compared
                            with each item, instead of looked up in the
                            list's sorted values. Exists for comparison.
        --no-subquery-end-gather  A subquery hop over a label past the
                            whole-label read ceiling reads one projected
                            record per end node, instead of gathering just
                            the nodes the hop reaches. Exists for comparison.
        --whole-label-read-max N  The label size past which a whole-label
                            column read is declined [default: 262144]. 0
                            keeps the default.
        --match-start-chunk N  How many start candidates a writing
                            statement's matcher carries through a path's
                            hops at once, testing its WHERE as rows finish
                            [default: 4096]. 0 carries every candidate at
                            once and tests the WHERE after collection, which
                            holds every candidate row in memory; it exists
                            for comparison.
        --max-message-mb N  The largest single message a client that has
                            logged on may send, 1 to 1024 [default: 64]. A
                            node whose properties together are larger is
                            written in one statement only under a larger N.
                            Before a LOGON a message is held to 64 KiB
                            whatever this says.
        --wide-column-mb N  What a label's column of one property may hold,
                            read whole, before a page of at most 1,024 rows
                            reads the property for its rows alone [default:
                            64]. 0 counts every column wide; it exists for
                            comparison.
        --prop-column-round-members N  A read of a cached property column
                            that finds a commit publishing after its wait
                            and its folds waits again once for every N of
                            the column's members, at most four times, before
                            it walks the label [default: 65536]. 0 makes
                            every read wait once and walk.
        --no-split-maintenance  The derived refresh runs at the tail of the
                            storage thread's loop instead of on its own
                            thread, so it cannot start until a spill or a
                            compaction returns. Exists for comparison.
        --range-fold-at N   Overlay size past which a range index's overlay
                            is folded into a new base off the readers'
                            threads, by the range-fold thread, or under
                            --no-range-fold-thread by the maintenance refresh
                            a step a pass [default: 4096]; a reader folds
                            only past 16 times N. A fold is one pass over the
                            whole index whatever it collapses, so a larger N
                            gives proportionally fewer folds at the same cost
                            each, paid for by catch-ups and range reads over
                            a bigger overlay. 0 keeps the default.
        --term-cache-max N  Fulltext term indexes held at once, per graph.
                            At it the least recently asked is let go of and
                            rebuilt on its next query [default: 0, every
                            fulltext index the graph declares].
        --statement-cache N Parsed statements cached per tenant (realm and
                            namespace) on each engine worker, so a RUN of
                            text that tenant has run before skips the parser.
                            Least recently used out first, within 8 MiB of
                            text per tenant [default: 1024]. 0 turns the
                            cache off.
        --statement-growth-report MODE
                            Whether a statement that grows the process's
                            memory by 32 MiB or more names itself in the log,
                            and how that is found out: `gated` asks a
                            statement only if it ran a millisecond or more,
                            from a sample at most 100 ms old; `exact` reads
                            the memory before and after every statement,
                            which is precise and costs two reads a
                            statement; `off` reports nothing [default:
                            gated]. The memory is the figure
                            --memory-max-mb is held to; where the process
                            cannot read it, nothing is read or reported.
        --no-parallel-group-fold
                            Fold every columnar group-by serially. By default
                            a group-by folds across the query pool when its
                            aggregates merge exactly (count, DISTINCT count,
                            collect, min, max); the answer is the serial
                            fold's.
        --parallel-group-fold
                            Names the default and changes nothing. Refused
                            beside --no-parallel-group-fold.
        --no-planner-statistics
                            Price inline property maps in MATCH patterns as
                            point lookups. By default they are priced by
                            per-property sketches (distinct values, most
                            common values, histograms) when ordering paths;
                            changes plans, never answers.
        --planner-statistics
                            Names the default and changes nothing. Refused
                            beside --no-planner-statistics.
        --range-sidecar-every-secs N
                            With --paged-dir: write each declared range
                            index's file again once it is N seconds old, also
                            while its graph is written to, so that a start
                            after a kill adopts it [default: 3600]; 0 writes
                            them only while a graph is at rest.
        --metrics-addr ADDR Serve Prometheus metrics at http://ADDR/metrics
                            (and /healthz), e.g. 127.0.0.1:9464. Off by
                            default. Bind it to loopback or a private
                            interface: the endpoint is plaintext and has no
                            authentication.
        --service           Windows only: run as a service the service
                            control manager started. A service stop is then
                            a stop like a termination signal's, and beacons
                            the audit trail. Refused anywhere else.
        --embed-provider SPEC  An embedding provider for ai.text.embed, repeatable:
                            name=N,url=https://HOST/v1,space=S,model=M[,ca=PEM]
                            [,key=FILE|secret=FILE,label=L|bearer=FILE][,timeout-ms=,batch=,
                            inflight=,rate=]. Refused at boot if it cannot be used
        --embed-builtin DIR The built-in embedder, `builtin` for ai.text.embed: a
                            small model computed in this process, whose files
                            lie in DIR. Off by default, and nothing is fetched:
                            `engram-server embed-model show` says which files.
                            For occasional use. Refused at boot if a file is
                            missing or is another
        --embed-builtin-own DIR  The same, with a model of your own of an
                            architecture that can be computed (modernbert):
                            config.json, tokenizer.json, model.safetensors and
                            1_Pooling/config.json
        --embed-builtin-length N  With --embed-builtin-own: vectors cut to N
                            numbers, where the model says they may be
        --no-deferred-reader-fold
                            A reader's adjacency repair folds its overlay into
                            a new base on the query thread, one pass over
                            every row of the table, instead of leaving the
                            fold to the maintenance refresh. Exists for
                            comparison.
        --no-deferred-members-fold
                            A reader's membership catch-up folds its overlay
                            into a new base on the query thread, a copy of
                            every id of the label, instead of leaving the
                            fold to the maintenance refresh. Exists for
                            comparison.
        --no-deferred-range-fold
                            A reader's range-index catch-up folds its overlay
                            into a new base on the query thread, one pass over
                            every entry of the index, instead of leaving the
                            fold to the range-fold thread (to the maintenance
                            refresh under --no-range-fold-thread). Exists
                            for comparison.
        --index-build-thread
                            A statement that seeks a property no index
                            declares waits for a thread of the server's to
                            build one, which goes on where the statement is
                            stopped, instead of building it on its own thread
                            and throwing it away then. Off by default.
        --gathers-in-turn   A statement that would read a whole label for
                            columns no cache holds waits for another's reading
                            of one of them, and for room beside the readings in
                            flight, instead of reading the label for itself at
                            once. Off by default.
        --no-adjacency-build-thread
                            A reader builds or rebuilds an adjacency table on
                            its query thread, and other readers of the table
                            wait for it, instead of asking a thread of its own
                            and reading from the store meanwhile. Exists for
                            comparison.
        --no-range-fold-thread
                            The maintenance refresh takes a range-index fold
                            one bounded step a pass, instead of a thread of
                            its own taking the steps one after another. Exists
                            for comparison.
        --no-unmetered-members-catch-up
                            A membership catch-up the label's log covers is
                            charged against the refresh pass's row budget at
                            one row per entry and deferred when it does not
                            fit; a label deferred until its log overflows is
                            rebuilt whole. Exists for comparison.
        --no-catch-up-allowance
                            While graphs of more than one realm are held,
                            each realm's refresh pass takes every catch-up
                            its labels' logs cover, instead of at most four
                            whole logs' entries a pass. Exists for
                            comparison.
        --no-realm-worker-share
                            While more than one tenant's realm is served,
                            the engine workers take sessions by arrival
                            alone, instead of each realm's on at most its
                            share of them, so one tenant's sessions can hold
                            every worker. The arm the share is measured
                            against: said at startup as a weakened default,
                            and refused by the production profile.
        --realm-worker-reserve N
                            The reserve-based share of the engine workers,
                            under measurement: while two or more tenants'
                            realms and no more than the workers are served, a
                            realm runs on any worker that leaves one free for
                            each other realm with nothing running, up to N of
                            them, instead of on at most its uniform share.
                            Said at startup as a weakened default, refused by
                            the production profile, and refused at 0 or
                            beside --no-realm-worker-share.
        --no-audit-aggregation
                            The audit trail takes every refusal a client
                            repeats as a record of its own and charges no
                            record to its session's share, instead of counting
                            the repeats into one record an interval. The arm
                            the counting is measured against: said at startup
                            as a weakened default, and refused by the
                            production profile.
        --no-adjacency-takes-unneeded-membership-half
                            The refresh pass's adjacency repairs take half of
                            a graph's rows even when no membership snapshot
                            needs the other half, which then goes unspent.
                            Exists for comparison.
        --no-cheap-repair-pricing  The maintenance refresh prices each stale
                            table's repair by walking its whole change set
                            and collecting every changed node, once per
                            table, instead of reading the logs' lengths.
                            Exists for comparison.
        --amortised-reader-repair  A single-node reader repairs a stale table
                            up to the change log's capacity instead of
                            declining at 8,192 rows and reading its own node
                            from the store. Off by default. Exists for
                            comparison: a decline is remembered for the
                            table's snapshot, so every reader behind it reads
                            from the store too.
        --no-bounded-derived-repair  The maintenance refresh hands out its row
                            budget first come, first served and takes one
                            repair whole however large, instead of sharing
                            the budget across every stale table and stopping
                            each repair at its share. Exists for comparison.
        --members-bitmap-after N  Base probes before a membership base is
                            answered from a presence bitmap [default: 4096].
                            0 never builds one.
        --no-hop-membership-contains  A hop's label filter materialises the
                            whole label per published snapshot and binary-
                            searches it, instead of asking the membership view.
                            Exists for comparison.
        --no-hop-count-memo  Every labelled cardinality estimate walks the
                            smaller label again instead of reusing the count
                            kept on the graph. Exists for comparison.
        --no-agg-topk       An ORDER BY + LIMIT over groups projects every
                            group and then truncates, instead of projecting
                            only the groups that survive. Exists for
                            comparison.
        --no-const-projection-fold  `MATCH … RETURN <constants> [LIMIT]`
                            enumerates the pattern as written instead of
                            being answered from the match count. Exists for
                            comparison.
        --no-directed-bound-probe  A directed fold close reads the row of the
                            node being enumerated, a different row every call,
                            instead of the bound endpoint's row. Exists for
                            comparison.
        --no-adj-snap-memo  Every adjacency probe rebuilds its (tag, types)
                            map key (a heap allocation for a typed hop) and
                            walks the table map, once per row. Exists for
                            comparison.
        --no-count-fold     A count(*) over a chain expands every hop instead
                            of folding its unmaterialised suffix into a
                            weight. Exists for comparison.
        --no-count-fold-memo  A var's level is recomputed per visit even when
                            it is a pure function of the node id. Exists for
                            comparison.
        --no-fold-child-order  A var's folded children run in pattern order
                            rather than semijoin-first. Exists for comparison.
        --no-count-only-reorder  A count(*) pattern's hops run in the order
                            written. Exists for comparison.
        --no-fold-hoisted-close  A fold close probes the adjacency table on
                            every probe instead of a copy of the bound node's
                            row, read once per binding and sorted by peer.
                            Exists for comparison.
        --fold-hoist-after N  Probes a binding of a close's bound node answers
                            through the table before its row is hoisted
                            [default: 8]. 0 hoists on the first probe. A
                            hoist costs the row; a probe costs a lookup.
        --no-fold-symmetry-breaking  A count fold enumerates every order of
                            an interchangeable var set instead of one order
                            times the factorial of the set's size. Exists for
                            comparison.
        --expand-truncation          Follow only `truncationLimit` edges out of
                                     each node on a variable-length hop (LDBC
                                     FinBench). Off by default: it changes
                                     answers by design.
        --no-index-order-page        Read and sort every node for `ORDER BY n.time
                                     DESC LIMIT 200`, and for `WHERE n.owner = $x
                                     .. ORDER BY n.time LIMIT 200`, instead of
                                     reading the page from the end or the
                                     beginning of a declared index over (time) or
                                     (owner, time). The rows are the same.
        --index-order-page           The default: the page is read from the index.
        --no-relationship-indexes    Make no index over a property of
                                     relationships and seek by none: a pattern
                                     that says a value of one reads every
                                     relationship of its type. The rows are the
                                     same.
        --no-ordered-page-behind     Make every row of a pattern before an
                                     `ORDER BY m.day LIMIT 20` is applied to
                                     them, instead of gathering the first rows
                                     behind its last hop a part at a time. The
                                     rows are the same.
        --composites-of-strings-alone
                                     Hold in a declared index over several
                                     properties only the nodes whose values are
                                     all strings, and seek it by all its keys
                                     alone. Off by default: it holds every node
                                     that has the first property, which takes
                                     more memory.
        --path-estimate              Choose which end of a both-ends-bound path
                                     of three or more hops to start from by an
                                     estimate of the whole path. Off by
                                     default, which compares the two ends'
                                     first hops.
        --no-rel-predicate-pushdown  Filter variable-length paths after
                                     enumerating them, instead of refusing an
                                     edge the path predicate already rejects.
        --no-prefix-streaming        Run every clause of a statement the
                                     streaming pipeline refuses as a whole (a
                                     procedure CALL mid-statement) on the
                                     materialising loop, instead of streaming
                                     its prefix. Exists for comparison.
        --no-exists-semi-seek        Answer a correlated EXISTS on a clause
                                     WHERE's AND spine through the general
                                     matcher a row, instead of the semi-seek
                                     planned once for the clause. Exists for
                                     comparison.
        --no-ordered-range-seek      Judge a range on a declared key whose
                                     bound is an integer or a float row by row
                                     over the label, instead of seeking the
                                     index within the bound's class. Exists
                                     for comparison.
        --no-range-bound-window      Probe each bound of a key bounded two or
                                     more times alone, instead of the one
                                     window the bounds leave. Exists for
                                     comparison.
        --no-sought-rows-from-columns
                                     Read a record for each id a seek finds,
                                     instead of its row from the label's
                                     cached columns where they are current.
                                     Exists for comparison.
        --no-block-returns           Keep no sampled record of the blocks
                                     the block cache lets go of and reads
                                     again. What the cache keeps is the
                                     same.
        --no-sorted-keys    Find the distinct rows and the joined rows of the
                            columnar pipeline by a tree of keys, where many
                            told apart by one node or two would be sorted.
                            Exists for comparison: the rows are the same.
        --no-prop-column-epoch-currency  Any commit anywhere retires every
                            cached property column, instead of only a commit
                            that moved the column's own label or property
                            epoch. Exists for comparison: it shows what the
                            column cache is worth under a write stream.
        --no-prop-column-restamp  Any commit to a graph retires each of its
                            cached property columns whose property has no
                            change log, and the next statement reads the whole
                            label again, instead of carrying the column past a
                            commit that touched neither its label nor its
                            property.
        --prop-column-restamp  The default: such a commit carries the column.
        --no-prop-column-fold  A commit that touched a cached property
                            column's label or property retires the column,
                            instead of noting the nodes it changed for the
                            column to read again. Exists for comparison; with
                            --no-prop-column-restamp it changes nothing.
        --prop-column-budget-mb N  The property-column cache's byte budget in
                            MiB [default: a sixteenth of the memory it may
                            use, at most 1024]. The relationship property
                            values kept have the same again. 0 turns both
                            off, which
                            exists to compare the cache against none; a small
                            value exercises eviction.
        --walk-note-age-ms N  How long a note of a walk that gave up at its
                            statement's share stands, in milliseconds
                            [default: 600000]. 0 keeps no note, so every
                            statement walks it and gives up; exists to
                            compare the decline against none.
        --no-order-peak-search  The count-only reorder keeps its greedy order,
                            which scores only the immediate step. Exists for
                            comparison.
        --no-derived-refresh  Do not refresh derived structures from the
                            maintenance thread; the next reader that needs
                            one brings it up to date instead. Exists for
                            comparison.
        --refresh-after-writes N  Commit-clock stamps between refreshes (a Bolt
                            write statement is ~3), 0 = tick only [default: 8192]
        --maintenance-tick-secs N  Maintenance thread tick, in seconds
                            [default: 5]
        --refresh-pass-rows N  Rows one refresh pass may re-read before
                            deferring the rest, 0 = unbounded [default: 250000]
        --no-group-commit   fsync once per write instead of once per batch of
                            requests. Slower under concurrent writers; exists
                            for comparison, not for production.
        --id-reservation N  Ids a session reserves per counter write, 0/1 = one
                            durable counter write per entity. The allocator
                            holds a global mutex across that write, so a
                            reservation removes it from N-1 of every N
                            allocations. Ids stay dense within a run; a restart
                            abandons the unused tail as a gap [default: 256]
        --cdc-retain N      Keep the last N in-memory commit-log entries when
                            the log is released at a seal, so a change-feed
                            consumer (db.cdc.query) can resume from up to N
                            entries back. ~150 B each [default: 0, release
                            everything durable]. --keep-full-log keeps all.
        --autocommit-retries N
                            Re-run a serialisable autocommit statement that
                            lost a race up to N times before answering it
                            Neo.TransientError.Transaction.Outdated, which
                            drivers retry. A bound against livelock
                            [default: 4096]
        --keep-full-log     Retain the whole in-memory commit log instead of
                            releasing it at a seal. ~150 B per version, and
                            it grows with the corpus. Needed only by a
                            change-feed (db.cdc.query) or replication consumer
                            that reads further back than the last seal.
        --no-guard-exemption  Two relationship writes touching one node abort
                            each other (they put the same guard row). Exists
                            for comparison; not a production setting.
        --no-constraint-epoch-cache  Re-probe the schema-epoch key on every
                            constrained write instead of registering it from a
                            cache hit. The key is absent until the first
                            constraint DDL and the sparse index cannot reject
                            it, so the probe descends every sealed segment.
                            Exists for comparison; not a production setting.
        --seal-after N      Seal the write tail into an immutable, lock-free
                            segment once it holds N versions [default: 65536]
        --compact-after N   Compact the sealed segments into one once there
                            are N of them (on a background thread) [default: 8]
        --no-tail-copyout   A span read holds every tail shard latch for each
                            window's merge, which excludes every writer for
                            its duration, instead of copying the window's tail
                            rows out one shard at a time. Exists for
                            comparison.
        --measurement-build Serve a build compiled with a measurement switch
                            that changes what it runs, asked for on cargo's
                            command line (every cancellation checkpoint
                            compiled out, say: no statement can be stopped).
                            Without it such a build refuses to start, naming
                            the switch; with it, it serves, said at startup
                            and in the audit trail as a weakened default. The
                            production profile refuses it. A release's build
                            holds no switch, and this changes nothing in it.
        --no-precision-locking
                            Stop validating each transaction's node-pattern
                            predicates, and the relationships its hops
                            walked, against the rows committed since its
                            snapshot. On by default, that validation closes
                            phantoms and aborts, for a retry, a statement
                            that would otherwise commit over one; off, the
                            isolation is read committed with read-set
                            validation.
        --precision-locking Names the default and changes nothing. Refused
                            beside --no-precision-locking.
        --background-write-mb-per-sec N
                            Paged only: hold a spilled segment, a compacted
                            segment and the derived sidecar a compaction
                            persists to N MB/s [default: 64; 0 = unpaced].
                            Unpaced, those writes can saturate the volume the
                            WAL shares, and commits stall behind them. A close
                            stops the wait.
        --background-sync-mb N
                            Paged only: sync a bulk background write (a
                            compacted segment, a persisted sidecar) every N
                            MiB [default: 32; 0 = only at the end of each
                            file], so the WAL's sync, which every commit waits
                            on, never queues behind more than N MiB of it. A
                            spilled segment is synced once, at its end.
                            Smaller is a shorter worst pause and slower
                            commits while a compaction runs.
        --backup-dir DIR    Paged only, with authentication on: back the
                            store up on a schedule, as BACKUP STORE does,
                            each backup into DIR/engram-<UTC moment>. DIR is
                            absolute, and neither inside --paged-dir nor
                            inside the WAL's own. A round that finds a backup
                            running is skipped; once a round's backup
                            finishes, older backups past --backup-keep, and
                            incomplete ones older than the newest complete,
                            are deleted; a failed round deletes only its
                            own partial copy. Nothing else in DIR is
                            touched. Backups are readable by the server's
                            user alone [default: no schedule]
        --backup-every SECS With --backup-dir: seconds from one round to the
                            next, the first due that long after the newest
                            complete backup in DIR, at once with none
                            [default: 86400; at least 60]
        --backup-keep N     With --backup-dir: the complete backups kept,
                            newest first [default: 2; at least 1]
        --backup-reserve-mb N
                            MiB the volume a backup goes to keeps free
                            after its copy (segments, WAL and a tenth of the
                            segments): a round's of the schedule, and a
                            BACKUP STORE's where this is given, which needs
                            room for the backup alone otherwise. One
                            without room for both is not begun. Rounds
                            of --backup-dir run before they prune, so
                            the volume holds --backup-keep + 1 copies at its
                            peak [default: 5% of the volume, at least
                            20 GiB]
        --no-background-compaction
                            Paged only: run a compaction on the maintenance
                            thread, so nothing spills until it returns.
                            Exists for comparison; by default it runs on its
                            own thread and spills continue beside it.
        --compact-every S   Paged only: never go longer than S seconds between
                            compactions while more than one segment exists.
                            Off by default. It asks for what the segment count
                            asks for: a young merge or a fold, by
                            --compact-fold-percent.
        --compact-fold-percent P
                            Paged only: while the segments sealed after the
                            last full compaction's output (the base) hold under
                            P% of its bytes, a compaction merges them alone and
                            leaves the base as it is; past P% it folds them and
                            the base into a new base. A history purge and
                            tombstone density fold whatever the share. 0 folds
                            at every compaction. Default 25.
        --bulk-ingest       Serve in bulk-ingest mode for a corpus load: writes
                            skip the commit log (durability by re-ingest, not
                            by replay), ids reserve in ranges, and autocommit
                            is not serialisable. Not with --data-dir. Restart
                            without it to serve normally.
        --verify-keystore-backup FILE
                            Prove a backed-up keystore (and the key table beside
                            it) recovers every key the LIVE table holds — the
                            one [keys] in --config names, or with no [keys] the
                            keystore generated beside --data-dir — opened with
                            the live unlock material, rows OpenBao wraps
                            unwrapped through OpenBao, without starting a
                            server, then exit. The live keystore itself is
                            refused. Only a complete proof is recorded. With -
                            for FILE, a plain tar archive of the two files is
                            read from standard input and kept in memory alone
        --hash-password     Read a password from standard input and print its
                            argon2id verifier, for a local account in the
                            configuration file, then exit.
    -h, --help              Print this help
    -V, --version           Print version

    An argument the server does not take, or one the audit, open-export,
    backup, verify-backup, restore, export or import command does not, is
    refused with exit status 2 before anything is read, locked, bound or
    written: a flag not listed (the closest one named), a value given after
    `=`, a number that does not parse, a flag given twice, and an ADDR, DIR
    or FILE anywhere but first.

COMMANDS:
    audit verify DIR        Verify the audit chain in DIR (DIR/audit.wal)
                            without changing a byte of it: every record's
                            hash, the chain against its latest beacon, that
                            beacon's MAC under the audit key, and where the
                            chain starts. The beacons and the audit key are
                            where the configuration places them: give the
                            --config the server boots with (none for the
                            built-in defaults). With --beacons FILE alone the
                            chain is compared against FILE without the key,
                            and a compared beacon could have been forged for
                            a cut chain. A missing DIR/audit.wal is reported
                            as missing. Exits 0 when the chain stands under
                            the audit key; 1 when it does not, or there is no
                            chain file; 2 for a usage error (a DIR that is not
                            a directory among them), a configuration that
                            does not load or an audit key that cannot be
                            read; 3 when it stands against beacons compared
                            without the key (--beacons alone).
    audit quarantine DIR    Set a chain the server refuses aside, byte for
                            byte, as DIR/audit.wal.quarantined-<ms>, and
                            start a new chain whose first record names it and
                            the last hash that verified. A chain deleted from
                            under its beacons is quarantined with nothing set
                            aside. Give the --config the server boots with
                            (none for the built-in defaults); its audit trail
                            must be DIR. The act is itself recorded. Exits 0
                            when done, 1 when not, 2 for a usage error.
    --data-dir DATA         For either command, when the configuration names
                            no [audit] dir or no [keys]: the data directory
                            the chain belongs to, whose generated keystore
                            holds the audit key [default: DIR without its
                            .audit suffix — the default chain of DATA is
                            DATA.audit]
    --beacons FILE          For either command: the chain's beacon file
                            [default: where the configuration places it]
    keystore init          Create the keystore that the --config names
                            under [keys], or the file named by --keystore,
                            before any server boots. Given a split K/N and a
                            share directory DIR, its unlock key is dealt into
                            N shares, any K of which open it, each written to
                            a file of its own (DIR/share-1 ...) and never
                            printed. It is the only way a keystore unlocked
                            by shares is made: a boot never deals shares.
                            Given an unlock SOURCE (file:PATH, env:NAME,
                            passphrase:file:PATH or passphrase:env:NAME), or
                            the configuration's own, it creates what a first
                            boot would. It refuses to overwrite a keystore or
                            a share; given a data directory it refuses an
                            unlock file on the data's filesystem, and given
                            the log directory a paged store keeps apart
                            (--wal-dir LOG), one on the log's filesystem.
    keystore rotate-root    With the server stopped, give the keystore the
                            configuration names a new root, rewrap every key
                            row under it and forget the old root. Recorded in
                            the audit trail of DATA (--data-dir) or of [audit]
                            dir. Given DATA or LOG, it refuses unlock material
                            on the data's or the log's filesystem, as a boot
                            does, unless allow_colocated_unlock accepts it.
    keystore change-unlock  With the server stopped, move the keystore to new
                            unlock material, shares dealt to files as keystore
                            init deals them or another SOURCE, retire the old,
                            and rotate the root, recorded as rotate-root is.
                            Given DATA or LOG, new material on the data's or
                            the log's filesystem (a SOURCE file, or the
                            shares' DIR) is refused before the keystore is
                            opened, unless allow_colocated_unlock accepts it;
                            the current material there is not, since the
                            change is how it is moved off.
    engram-server backup --data-dir DIR --out FILE [--config FILE]
                            Copy DIR's write-ahead log to FILE, with a
                            manifest beside it (FILE.manifest.json) holding
                            the record count and the chain head. Safe while
                            the server runs: the live log is read, never
                            opened for writing. For a directory encrypted at
                            rest the manifest carries a MAC under the store's
                            keys — those of --config's [keys], else the
                            keystore generated beside DIR — and with neither
                            the backup is refused, nothing written.
        --out FILE          Where to write the backup.
    engram-server verify-backup FILE|DIR [--config FILE] [--data-dir DATA] [--accept-unproved]
    engram-server verify-backup DIR [DIR ...] --figures
                            Check a backup's chain and its manifest; exit 1 if
                            either disagrees (a truncated backup is caught by
                            the head). With the keys (--config's [keys], or
                            those generated beside DATA) a sealed backup's
                            manifest MAC is checked too; without them the
                            report says it was not authenticated. A sealed
                            backup whose manifest carries no MAC is refused.
                            DIR is a paged store's backup, as BACKUP STORE
                            wrote it: every block of every segment is read
                            too, and a sealed one is refused without its keys
                            (with DATA, those generated beside the paged
                            directory). It changes nothing of the backup and
                            starts no server. Exits 0 when the backup is whole;
                            4 when it is whole and in the clear though keys are
                            given, which prove nothing of it, unless
                            --accept-unproved is given: the report says NOT
                            PROVED either way. Exits 5 when it is whole as far
                            as it was read, but a key could not be had, so what
                            is under it was not checked (NOT CHECKED): it may
                            pass when asked again.
        --figures           Print what the manifest of each DIR says, a line
                            each, and verify nothing: its date, its segments
                            and their bytes, where its log starts, its
                            records, the head it was cut at, the last whole
                            commit, and whether records are missing below the
                            head. No key is asked for, and neither a segment
                            nor a log is read. Exits 0 when each is whole by
                            its own figures, 3 when one lacks records, else 1
                            when one was stopped before its end or is no
                            paged backup.
    engram-server restore --from FILE --data-dir DIR [--as-of TS] [--config FILE] [--accept-unproved]
    engram-server restore --from BACKUP --paged-dir NEWDIR [--wal-dir DIR] [--as-of TS] [--config FILE]
                          [--accept-unproved]
                            Restore a backup into the empty directory DIR, and
                            verify the result by opening it as the server would.
                            A backup of a directory encrypted at rest is opened
                            under its keys — --config's [keys], else the
                            keystore generated beside DIR — and DIR is marked
                            encrypted; without them it is refused, and nothing
                            is written. A refused restore leaves DIR as it was.
        --from FILE         The backup to restore.
        --as-of TS          Restore only what was committed at or before commit
                            timestamp TS — never half a transaction.
        --accept-unproved   Restore a backup in the clear though keys are
                            given, which prove nothing of it. Without it such
                            a backup is refused, and nothing is written.
    engram-server export --data-dir DIR --label L --out FILE [--props a,b]
                         [--as-of TS] [--format parquet|arrow] [--config FILE]
                            Write the nodes of label L as a Parquet (default)
                            or Arrow IPC file: one row per node, a column per
                            property, an embedding as FixedSizeList<Float32>.
                            Reads DIR's log without opening it for writing, so
                            it is safe beside a running server; --as-of exports
                            the graph as it stood at a commit timestamp. With
                            --config, a DIR encrypted at rest is opened with
                            the keys the file names (its [keys], else the
                            keystore generated beside DIR) and exported in the
                            clear to a new FILE only its owner may read, on
                            the file's audit trail first; it holds the key
                            table while it runs, so stop the server serving
                            these keys first. Without --config such a DIR is
                            refused. A DIR whose marker is gone is refused
                            either way, told by the key table or its files.
        --label L           The label whose nodes are exported or imported.
        --props a,b         Export only these properties.
        --format F          parquet or arrow.
    engram-server embed-model show | check DIR | check-own DIR
                            The models of the built-in embedder: which files
                            each is made of, where they are published, their
                            lengths, sums and licence; or whether DIR holds
                            one that can be used. It starts no server and
                            fetches nothing.
    engram-server open-export FILE [--config FILE] [--data-dir DATA] [--out OUT]
                            Open a sealed export a server wrote
                            (engram.export.file) under the keys it was sealed
                            with — --config's [keys], or the keystore
                            generated beside DATA — and print it, one JSON
                            object per line: its header, every node (or
                            relationship), and the end that counts them.
                            With --out, write it to OUT instead, a new file
                            outside DATA that only its owner may read; a
                            Parquet export is written so, never printed. A
                            file cut short, changed or put together from
                            another is refused. The opening is recorded in
                            the audit trail before a line is printed or
                            written, and holds the key table while it runs:
                            stop the server serving these keys first.
    engram-server import --data-dir DIR --label L --in FILE [--plaintext]
                         [--config FILE]
                            Load a Parquet or Arrow file as nodes of label L,
                            durably, one committed transaction per batch.
                            Refuses while a server holds DIR. With --config,
                            a DIR encrypted at rest takes the nodes sealed
                            under the keys the file names, and a DIR holding
                            no data is encrypted at rest first, as a server's
                            first boot would; without it a DIR encrypted at
                            rest is refused, judged as export judges it.
        --in FILE           The dataset file to load.
        --plaintext         Accept that a DIR holding no data is written in
                            the clear and stays unencrypted at rest (a server
                            would encrypt it; an import writes in the clear).

ENVIRONMENT:
    ENGRAM_SERVER_WORKERS   Default for --workers

SECURITY:
    Authentication, TLS and mutual TLS are configured in the file given to
    --config. Clients authenticate by default; a server bound to anything but
    loopback refuses to start in plaintext, or with authentication off, unless
    the file says so. See SECURITY.md.
";

/// The value after `flag` in `args`.
fn flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a String> {
    args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1))
}

/// Print a refusal and exit 1: a failed backup or restore must not look like
/// a success to a script.
fn refuse(what: &str, e: &dyn std::fmt::Display) -> ! {
    eprintln!("[engram-server] {what} refused: {e}");
    exit(1)
}

/// `engram-server export --data-dir DIR --label L --out FILE [--props a,b]
/// [--as-of TS] [--format parquet|arrow] [--config FILE]`.
fn export_command(args: &[String]) -> std::io::Result<()> {
    refuse_what_is_not_taken("`export`", args, 2, &[], EXPORT_FLAGS);
    let (Some(dir), Some(label), Some(out)) = (
        flag_value(args, "--data-dir"),
        flag_value(args, "--label"),
        flag_value(args, "--out"),
    ) else {
        refuse("export", &"it needs --data-dir DIR, --label L and --out FILE");
    };
    let props: Option<Vec<String>> = flag_value(args, "--props")
        .map(|p| p.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect());
    let as_of = match flag_value(args, "--as-of") {
        None => None,
        Some(v) => match v.parse::<u64>() {
            Ok(ts) => Some(ts),
            Err(_) => refuse("export", &format!("--as-of takes a commit timestamp, got `{v}`")),
        },
    };
    let format = match flag_value(args, "--format") {
        None => engram_server::dataset::Format::Parquet,
        Some(f) => match engram_server::dataset::Format::parse(f) {
            Some(f) => f,
            None => refuse("export", &format!("--format is parquet or arrow, got `{f}`")),
        },
    };
    let (dir_path, out_path) = (std::path::Path::new(dir), std::path::Path::new(out));
    // With `--config`, the key holder's tool (the owner's rule that a key
    // holder keeps a cleartext export; ledger L-1578), as the library's and
    // the C API's are: a directory encrypted at rest is opened with the keys
    // the file names and exported in the clear, on its audit trail first.
    // Without it the keys generated beside the directory only judge it —
    // their key table says, of a directory whose at-rest marker is gone,
    // whether it was encrypted — and a sealed directory is refused.
    let exported = match configured(args, "export") {
        Some(sec) => engram_server::dataset::export_keyed(dir_path, out_path, label, props.as_deref(), as_of, format, &sec),
        None => {
            let keys = operator_keys(args, "export", Some(dir_path));
            engram_server::dataset::export_with(dir_path, out_path, label, props.as_deref(), as_of, format, keys.as_ref())
        }
    };
    match exported {
        Ok(r) => {
            println!(
                "[engram-server] exported {} {label} node(s) as of commit ts {} to {out}: {}",
                r.rows,
                r.as_of,
                r.columns.join(", ")
            );
            println!("[engram-server] {}", engram_server::dataset::THE_ONE_GRAPH);
            Ok(())
        }
        Err(e) => refuse("export", &e),
    }
}

/// `engram-server import --data-dir DIR --label L --in FILE [--plaintext]
/// [--config FILE]`.
fn import_command(args: &[String]) -> std::io::Result<()> {
    refuse_what_is_not_taken("`import`", args, 2, &[], IMPORT_FLAGS);
    let (Some(dir), Some(label), Some(input)) = (
        flag_value(args, "--data-dir"),
        flag_value(args, "--label"),
        flag_value(args, "--in"),
    ) else {
        refuse("import", &"it needs --data-dir DIR, --label L and --in FILE");
    };
    let plaintext = args.iter().any(|a| a == "--plaintext");
    let (dir_path, input_path) = (std::path::Path::new(dir), std::path::Path::new(input));
    // With `--config`, what is loaded is sealed under the keys the file names
    // where a server serving the directory with it would seal it (ledger
    // L-1578); without it a sealed directory is refused, as export refuses it.
    let imported = match configured(args, "import") {
        Some(sec) => engram_server::dataset::import_keyed(dir_path, input_path, label, plaintext, &sec),
        None => {
            let keys = operator_keys(args, "import", Some(dir_path));
            engram_server::dataset::import_with(dir_path, input_path, label, plaintext, keys.as_ref())
        }
    };
    match imported {
        Ok(r) => {
            println!(
                "[engram-server] imported {} {label} node(s) in {} committed batch(es): {}",
                r.rows,
                r.batches,
                r.columns.join(", ")
            );
            println!("[engram-server] {}", engram_server::dataset::THE_ONE_GRAPH);
            Ok(())
        }
        Err(e) => refuse("import", &e),
    }
}

/// The security configuration `--config` names, read as a boot reads it: a
/// file that does not load refuses `what`. `None` without `--config`.
fn configured(args: &[String], what: &str) -> Option<engram_server::config::SecurityConfig> {
    flag_value(args, "--config").map(|path| {
        engram_server::config::SecurityConfig::load(std::path::Path::new(path)).unwrap_or_else(|e| refuse(what, &e))
    })
}

/// The keys an operator's backup tool opens a sealed backup with, and whose
/// key table the dataset tool asks whether a directory was encrypted: the
/// `[keys]` of the `--config` given, or — with no file, or none in it — the
/// keystore generated beside `beside` (`DIR.keys`), where a server with no
/// `[keys]` keeps it, when that keystore is there. `None`: no keys, and the
/// tool says what that means for what it did.
fn operator_keys(args: &[String], what: &str, beside: Option<&std::path::Path>) -> Option<engram_server::config::KeySettings> {
    let configured = flag_value(args, "--config").and_then(|path| {
        match engram_server::config::SecurityConfig::load(std::path::Path::new(path)) {
            Ok(s) => s.keys,
            Err(e) => refuse(what, &e),
        }
    });
    configured.or_else(|| {
        beside
            .map(engram_server::at_rest::default_keys)
            .filter(|k| k.keystore.exists())
    })
}

/// `engram-server backup --data-dir DIR --out FILE [--config FILE]`.
fn backup_command(args: &[String]) -> std::io::Result<()> {
    refuse_what_is_not_taken("`backup`", args, 2, &[], BACKUP_FLAGS);
    let (Some(dir), Some(out)) = (flag_value(args, "--data-dir"), flag_value(args, "--out")) else {
        refuse("backup", &"it needs --data-dir DIR and --out FILE");
    };
    let keys = operator_keys(args, "backup", Some(std::path::Path::new(dir)));
    match engram_server::backup::backup_verified(std::path::Path::new(dir), std::path::Path::new(out), keys.as_ref()) {
        Ok(v) => {
            let m = &v.manifest;
            println!(
                "[engram-server] backed up {} record(s), commit ts {}..{}, head {}, to {out}{}{}",
                m.entries,
                m.first_ts.unwrap_or(0),
                m.last_ts.unwrap_or(0),
                m.head,
                // A sealed directory's backup is authenticated, or refused.
                if m.sealed {
                    "; encrypted at rest, its manifest authenticated under the store's keys"
                } else {
                    "; a plaintext directory, so its manifest carries no MAC"
                },
                said_of_the_unasked(v.keys_unasked)
            );
            Ok(())
        }
        Err(e) => refuse("backup", &e),
    }
}

/// `engram-server verify-backup FILE|DIR [--config FILE] [--data-dir DATA]
/// [--accept-unproved]`, and
/// `verify-backup DIR.. --figures`, which reads the manifests alone.
fn verify_backup_command(args: &[String]) -> std::io::Result<()> {
    // One backup is verified; the figures of several are told in one call.
    let figures = args.iter().any(|a| a == "--figures");
    let named = args.iter().take_while(|a| !a.starts_with('-')).count();
    let leading = if figures { vec!["DIR"; named.max(1)] } else { vec!["FILE"] };
    refuse_what_is_not_taken("`verify-backup`", args, 2, &leading, VERIFY_BACKUP_FLAGS);
    // A first argument that is a flag is no FILE: the check above takes a
    // command line with FILE left out, and the backup is not looked for
    // under a flag's name.
    let Some(file) = args.first().filter(|a| !a.starts_with('-')) else {
        refuse("verify-backup", &"it needs the backup FILE, or the directory BACKUP STORE wrote");
    };
    if figures {
        let accepts = args.iter().any(|a| a == "--accept-unproved");
        if accepts || flag_value(args, "--config").is_some() || flag_value(args, "--data-dir").is_some() {
            eprintln!(
                "[engram-server] `--figures` takes no --config, no --data-dir and no --accept-unproved: it asks for no \
                 key and verifies nothing. Leave it out to verify a backup under its keys"
            );
            exit(2);
        }
        exit(engram_server::backup_figures::tell(&args[..named], &mut std::io::stdout())?);
    }
    let keys = operator_keys(args, "verify-backup", flag_value(args, "--data-dir").map(std::path::Path::new));
    if std::path::Path::new(file).is_dir() {
        return verify_paged_backup_command(args, file, keys.as_ref());
    }
    match engram_server::backup::verify_backup_with(std::path::Path::new(file), keys.as_ref()) {
        Ok(v) => {
            let (first, last) = said_of_keys_that_prove_nothing(v.mac, keys.is_some());
            println!(
                "[engram-server] {first}{file} is whole: {} record(s), commit ts {}..{}, head {}; {}{}{last}",
                v.manifest.entries,
                v.manifest.first_ts.unwrap_or(0),
                v.manifest.last_ts.unwrap_or(0),
                v.manifest.head,
                v.mac.describe(),
                said_of_the_unasked(v.keys_unasked)
            );
            verified_as(args, v.keys_unasked, first.is_empty())
        }
        Err(e) => refuse("verify-backup", &e),
    }
}

/// `verify-backup` of the paged backup in the directory `dir`.
fn verify_paged_backup_command(
    args: &[String],
    dir: &str,
    keys: Option<&engram_server::config::KeySettings>,
) -> std::io::Result<()> {
    let verified = keys
        .map(engram_server::paged_backup::keys_from)
        .transpose()
        .and_then(|keys| engram_server::paged_backup::verify_paged_backup(std::path::Path::new(dir), keys.as_ref()));
    match verified {
        Ok(v) => {
            let m = &v.manifest;
            let mac = if v.authenticated {
                engram_server::backup::ManifestMac::Verified
            } else {
                engram_server::backup::ManifestMac::Absent
            };
            let (first, last) = said_of_keys_that_prove_nothing(mac, keys.is_some());
            println!(
                "[engram-server] {first}{dir} is whole: {} segment(s), every block of them read, and {} log record(s) from \
                 sequence {} up to the head at {}, chain head {}; {}{}{last}",
                m.segments.len(),
                m.wal_entries,
                m.wal_first_seq,
                m.head_seq,
                m.wal_head,
                mac.describe(),
                said_of_the_unasked(v.keys_unasked)
            );
            verified_as(args, v.keys_unasked, first.is_empty())
        }
        Err(e) => refuse("verify-backup", &e),
    }
}

/// `verify-backup`'s exit status for a backup that is whole and in the clear, which
/// the keys given prove nothing of. 3 is its `--figures`' for missing records.
const NOT_PROVED: i32 = 4;

/// `verify-backup`'s exit status for a backup that is whole as far as it was read,
/// some of the keys it was written under not to be had: what is under them was not
/// checked, and may pass once they are there.
const NOT_CHECKED: i32 = 5;

/// The end of a verification that found nothing wrong with a backup: with a status of
/// its own where `keys_unasked` of its key generations could not be had, whatever is
/// accepted, and where it is not `proved` by the keys given and `--accept-unproved` is
/// not.
fn verified_as(args: &[String], keys_unasked: usize, proved: bool) -> std::io::Result<()> {
    if keys_unasked > 0 {
        exit(NOT_CHECKED)
    }
    if proved || args.iter().any(|a| a == "--accept-unproved") {
        return Ok(());
    }
    exit(NOT_PROVED)
}

/// What is said of `keys` key generations that could not be had as a backup was
/// held against its keys.
fn said_of_the_unasked(keys: usize) -> String {
    if keys == 0 {
        return String::new();
    }
    format!(
        "; NOT CHECKED: {keys} of the key generations it was written under could not be had now, so whether these keys \
         open what is under them is not known"
    )
}

/// What a restore says first and last of the backup at `from`: that nothing
/// authenticated it, where nothing did, so that nobody has to read for it.
fn said_of_the_proof(mac: engram_server::backup::ManifestMac, from: &str) -> (&'static str, String) {
    if mac == engram_server::backup::ManifestMac::Verified {
        return ("", String::new());
    }
    (
        "NOTHING AUTHENTICATED THIS BACKUP: ",
        format!(" Nothing authenticated this backup: whoever can write to {from} can have written it"),
    )
}

/// What `verify-backup` says first and last of a backup in the clear it was given
/// `keys` for.
fn said_of_keys_that_prove_nothing(mac: engram_server::backup::ManifestMac, keys: bool) -> (&'static str, &'static str) {
    if !keys || mac != engram_server::backup::ManifestMac::Absent {
        return ("", "");
    }
    (
        "NOT PROVED: ",
        "; the keys given prove nothing of it: it may be from before the database was encrypted, or not be the backup \
         that was taken",
    )
}

/// What `restore` does with a backup in the clear, `keys` given or found for it.
fn restores_in_the_clear(args: &[String], keys: bool) -> engram_server::backup::InTheClear {
    use engram_server::backup::InTheClear;
    if keys && !args.iter().any(|a| a == "--accept-unproved") { InTheClear::Refused } else { InTheClear::Taken }
}

/// Refuse a `restore` of the backup at `from` for `why`.
fn refuse_restore(from: &str, why: &engram_server::backup::BackupError) -> ! {
    match why {
        engram_server::backup::BackupError::NothingProvesIt => refuse(
            "restore",
            &format!(
                "the backup {from} is in the clear, and keys were given, or found beside the new directory, as for an \
                 encrypted one. They prove nothing of it: it may be from before the database was encrypted, or not be \
                 the backup that was taken. Nothing was written. To restore it all the same, unproved, give \
                 --accept-unproved"
            ),
        ),
        _ => refuse("restore", why),
    }
}

/// `engram-server restore --from FILE --data-dir DIR [--as-of TS] [--config FILE]
/// [--accept-unproved]`.
fn restore_command(args: &[String]) -> std::io::Result<()> {
    refuse_what_is_not_taken("`restore`", args, 2, &[], RESTORE_FLAGS);
    // A paged store's backup — a directory `BACKUP STORE TO` wrote (ledger
    // L-2180) — restored into a new paged directory, its log beside it or,
    // with `--wal-dir`, in the log directory the server will be given.
    if let Some(paged) = flag_value(args, "--paged-dir") {
        if flag_value(args, "--data-dir").is_some() {
            refuse("restore", &"--paged-dir or --data-dir, not both: a paged backup restores into a paged directory");
        }
        let Some(from) = flag_value(args, "--from") else {
            refuse("restore", &"it needs --from BACKUP, the directory BACKUP STORE wrote");
        };
        let as_of = match flag_value(args, "--as-of") {
            None => None,
            Some(v) => match v.parse::<u64>() {
                Ok(ts) => Some(ts),
                Err(_) => refuse("restore", &format!("--as-of takes a commit timestamp, got `{v}`")),
            },
        };
        let at_rest = match operator_keys(args, "restore", None) {
            Some(k) => match engram_server::paged_backup::keys_from(&k) {
                Ok(ar) => Some(ar),
                Err(e) => refuse("restore", &e),
            },
            None => None,
        };
        let wal_dir = flag_value(args, "--wal-dir");
        let clear = restores_in_the_clear(args, at_rest.is_some());
        match engram_server::paged_backup::restore_paged_proved(
            std::path::Path::new(from),
            std::path::Path::new(paged),
            wal_dir.map(std::path::Path::new),
            at_rest,
            as_of,
            clear,
        ) {
            Ok(r) => {
                let start = match wal_dir {
                    Some(w) => format!("--paged-dir {paged} --wal-dir {w}"),
                    None => format!("--paged-dir {paged}"),
                };
                let mac = if r.authenticated {
                    engram_server::backup::ManifestMac::Verified
                } else {
                    engram_server::backup::ManifestMac::Absent
                };
                let (first, last) = said_of_the_proof(mac, from);
                println!(
                    "[engram-server] {first}restored {} segment(s) and {} log record(s) (last commit ts {}) into {paged}, \
                     the log at {}; verified and opened as the server opens it; {}{}. Start the server with {start}.{last}",
                    r.segments,
                    r.entries,
                    r.last_ts.unwrap_or(0),
                    r.wal.display(),
                    mac.describe(),
                    said_of_the_unasked(r.keys_unasked)
                );
                return Ok(());
            }
            Err(e) => refuse_restore(from, &e),
        }
    }
    if flag_value(args, "--wal-dir").is_some() {
        refuse(
            "restore",
            &"--wal-dir places a paged backup's log (with --paged-dir): a --data-dir restore writes its log beside the data",
        );
    }
    let (Some(from), Some(dir)) = (flag_value(args, "--from"), flag_value(args, "--data-dir")) else {
        refuse("restore", &"it needs --from FILE and --data-dir DIR");
    };
    let as_of = match flag_value(args, "--as-of") {
        None => None,
        Some(v) => match v.parse::<u64>() {
            Ok(ts) => Some(ts),
            Err(_) => refuse("restore", &format!("--as-of takes a commit timestamp, got `{v}`")),
        },
    };
    let keys = operator_keys(args, "restore", Some(std::path::Path::new(dir)));
    let clear = restores_in_the_clear(args, keys.is_some());
    let (backup, into) = (std::path::Path::new(from), std::path::Path::new(dir));
    match engram_server::backup::restore_proved(backup, into, as_of, keys.as_ref(), clear) {
        Ok(r) => {
            let (first, last) = said_of_the_proof(r.mac, from);
            println!(
                "[engram-server] {first}restored {} record(s) (last commit ts {}) into {}; verified \
                 faithful{}; {}{}. Start the server with --data-dir {dir}{}.{last}",
                r.entries,
                r.last_ts.unwrap_or(0),
                r.wal.display(),
                if r.sealed { ", opened under its keys, and marked encrypted at rest" } else { "" },
                r.mac.describe(),
                said_of_the_unasked(r.keys_unasked),
                if r.sealed { " and the same keys" } else { "" }
            );
            Ok(())
        }
        Err(e) => refuse_restore(from, &e),
    }
}

/// Refuse the boot once the data directory's lock is held: the lock is let go
/// first, and so is the lock on a paged store's log directory (`wal_lock`,
/// with `--wal-dir`). `std::process::exit` runs no destructors, so a refusal
/// that exited holding one would leave a LOCK record naming a process that
/// never served, which the next start would take over and report as left by
/// a holder that died. Nothing has been served and nothing writes yet, so
/// letting go is safe.
fn refuse_unlocking(lock: Option<DirLock>, wal_lock: Option<DirLock>, code: i32) -> ! {
    drop(wal_lock);
    drop(lock);
    exit(code)
}

/// Serve `make_store`'s database on `listener` until a termination signal,
/// or a write-ahead log that refused a write, stops it — then exit, the data
/// directory's `lock` and a paged store's log directory's `wal_lock`
/// released together once nothing that could write is running, and kept
/// together otherwise (`engram_server::process::serve_until_stopped`, which
/// holds both on every path out, a boot that fails included).
fn serve(
    listener: TcpListener,
    make_store: impl FnOnce() -> (Store, Realm, Namespace) + Send + 'static,
    cfg: ServerConfig,
    lock: Option<DirLock>,
    wal_lock: Option<DirLock>,
) -> std::io::Result<()> {
    let opts = engram_server::host::HostOptions {
        // A durability failure ends the process, so a restart recovers the
        // durable prefix — by the stop, which releases the lock.
        fatal: engram_server::control::FatalPolicy::Abort,
        serve_on: Some(listener.local_addr()?),
        // The binary honours the ENGRAM_* variables, as it always has.
        read_environment: true,
        ..engram_server::host::HostOptions::default()
    };
    let locks = lock.into_iter().chain(wal_lock);
    let stopped = match engram_server::process::serve_until_stopped(listener, make_store, cfg, opts, locks) {
        Ok(stopped) => stopped,
        // The production profile's refusal of a --data-dir log that keeps
        // plaintext from before its switch to encryption at rest, which only
        // the boot can find, once the store has read its log (ledger L-798):
        // refused as every setting the profile refuses is, said as they are
        // and with exit status 2. The boot let go of the locks with its
        // error, having stopped what it started.
        Err(e) if e.get_ref().is_some_and(|inner| inner.is::<engram_server::at_rest::PlaintextLogRefused>()) => {
            eprintln!("[engram-server] {e}");
            exit(2)
        }
        Err(e) => return Err(e),
    };
    exit(stopped.exit_code())
}

/// End the process with status `code` — and first, run as a Windows service,
/// say the service has stopped with it ([`engram_server::process::service_stopped`]):
/// the service control manager then hears the service stop, whether it
/// served or was refused before it could, rather than see its process end
/// and take that for a failure to recover from. Every exit this file makes
/// is made here; the stop a signal, a console event or a service control
/// asks for says the same before it exits
/// (`engram_server::stop_on_termination_signals`).
fn exit(code: i32) -> ! {
    engram_server::process::service_stopped(code);
    std::process::exit(code)
}

/// A lever that is on by default: `off_flag` turns it off, `on_flag` (the
/// flag from when it was opt-in) keeps it on, and both together are refused
/// rather than resolved by position. Both are LITERALS at every call site,
/// so the docs gate, which reads the flags this file parses, sees them.
fn on_unless_refused(args: &[String], on_flag: &str, off_flag: &str, default: bool) -> bool {
    let on = args.iter().any(|a| a == on_flag);
    let off = args.iter().any(|a| a == off_flag);
    if on && off {
        eprintln!("[engram-server] {on_flag} and {off_flag} contradict each other; give one");
        exit(2);
    }
    !off && (on || default)
}

/// Every flag the server takes when it serves, and what each takes.
///
/// The parser below looks for each flag it knows, and so passed over every
/// other argument in silence: before the binary had `--no-realm-worker-share`
/// the switch was accepted and ignored, and a comparison run with a switch
/// misspelt, a value written `--flag=value` or a number that did not parse
/// timed the default arm and said nothing (ledger L-1685). Now an argument
/// that is not one of these is refused by name before anything is read,
/// locked or bound ([`refuse_what_is_not_taken`]). The docs gate holds each
/// flag table to the flags its own command reads (this one to `main` and
/// what it calls, short of another command), both ways: a flag cannot be
/// taken here and ignored, nor read and refused. So each command's flags are
/// LITERALS where it reads them, in a function that names its table or one
/// that function calls.
const SERVE_FLAGS: &[(&str, Takes)] = &[
    ("--service", Takes::Nothing),
    ("--hash-password", Takes::Nothing),
    ("--config", Takes::Value),
    ("-d", Takes::Value),
    ("--data-dir", Takes::Value),
    ("--paged-dir", Takes::Value),
    ("--paged-cache-mb", Takes::Number),
    ("--wal-dir", Takes::Value),
    ("--accept-lost-log", Takes::Nothing),
    ("--measurement-build", Takes::Nothing),
    ("--workers", Takes::Number),
    ("--standby-workers", Takes::Number),
    ("--query-parallelism", Takes::Number),
    ("--auth-threads", Takes::Number),
    ("--auth-queue", Takes::Number),
    ("--max-connections", Takes::Number),
    ("--resident-graphs", Takes::Number),
    ("--memory-max-mb", Takes::Number),
    ("--row-budget", Takes::Number),
    ("--max-message-mb", Takes::Number),
    ("--read-timeout-secs", Takes::Number),
    ("--seal-after", Takes::Number),
    ("--compact-after", Takes::Number),
    ("--verify-keystore-backup", Takes::Value),
    ("--no-realm-worker-share", Takes::Nothing),
    ("--realm-worker-reserve", Takes::Number),
    ("--no-audit-aggregation", Takes::Nothing),
    ("--no-tail-copyout", Takes::Nothing),
    ("--no-lazy-stale-serve", Takes::Nothing),
    ("--no-writer-column-filter", Takes::Nothing),
    ("--no-sorted-distinct-ids", Takes::Nothing),
    ("--no-writer-clause-scan", Takes::Nothing),
    ("--no-bound-end-seek", Takes::Nothing),
    ("--no-undeclared-map-seek", Takes::Nothing),
    ("--seal-wide-records-in-chunks", Takes::Nothing),
    ("--no-hop-from-relationships", Takes::Nothing),
    ("--no-few-far-ends", Takes::Nothing),
    ("--no-distinct-by-alias", Takes::Nothing),
    ("--no-judged-by-batches", Takes::Nothing),
    ("--no-wait-by-price", Takes::Nothing),
    ("--no-column-work-outside-lock", Takes::Nothing),
    ("--no-list-prelude", Takes::Nothing),
    ("--no-bind-at-the-breaker", Takes::Nothing),
    ("--no-seed-filter-by-conjunct", Takes::Nothing),
    ("--no-windowed-expansion", Takes::Nothing),
    ("--no-rel-seed-table-ask", Takes::Nothing),
    ("--no-staged-conjuncts", Takes::Nothing),
    ("--no-stage-conditions-early", Takes::Nothing),
    ("--no-adj-change-filter", Takes::Nothing),
    ("--no-single-node-stale-walk", Takes::Nothing),
    ("--single-flight-repair", Takes::Nothing),
    ("--no-subquery-end-gather", Takes::Nothing),
    ("--no-column-in-lookup", Takes::Nothing),
    ("--whole-label-read-max", Takes::Number),
    ("--match-start-chunk", Takes::Number),
    ("--wide-column-mb", Takes::Number),
    ("--prop-column-round-members", Takes::Number),
    ("--no-split-maintenance", Takes::Nothing),
    ("--range-fold-at", Takes::Number),
    ("--range-sidecar-every-secs", Takes::Number),
    ("--metrics-addr", Takes::Value),
    ("--embed-provider", Takes::Values),
    ("--embed-builtin", Takes::Value),
    ("--embed-builtin-own", Takes::Value),
    ("--embed-builtin-length", Takes::Number),
    ("--term-cache-max", Takes::Number),
    ("--statement-cache", Takes::Number),
    ("--statement-growth-report", Takes::Value),
    ("--parallel-group-fold", Takes::Nothing),
    ("--no-parallel-group-fold", Takes::Nothing),
    ("--planner-statistics", Takes::Nothing),
    ("--no-planner-statistics", Takes::Nothing),
    ("--no-deferred-members-fold", Takes::Nothing),
    ("--no-deferred-range-fold", Takes::Nothing),
    ("--no-adjacency-build-thread", Takes::Nothing),
    ("--index-build-thread", Takes::Nothing),
    ("--gathers-in-turn", Takes::Nothing),
    ("--no-range-fold-thread", Takes::Nothing),
    ("--no-deferred-reader-fold", Takes::Nothing),
    ("--no-unmetered-members-catch-up", Takes::Nothing),
    ("--no-catch-up-allowance", Takes::Nothing),
    ("--no-adjacency-takes-unneeded-membership-half", Takes::Nothing),
    ("--no-cheap-repair-pricing", Takes::Nothing),
    ("--amortised-reader-repair", Takes::Nothing),
    ("--no-bounded-derived-repair", Takes::Nothing),
    ("--no-hop-membership-contains", Takes::Nothing),
    ("--no-hop-count-memo", Takes::Nothing),
    ("--no-agg-topk", Takes::Nothing),
    ("--no-const-projection-fold", Takes::Nothing),
    ("--no-directed-bound-probe", Takes::Nothing),
    ("--no-adj-snap-memo", Takes::Nothing),
    ("--no-count-fold", Takes::Nothing),
    ("--no-count-fold-memo", Takes::Nothing),
    ("--no-fold-child-order", Takes::Nothing),
    ("--no-count-only-reorder", Takes::Nothing),
    ("--fold-hoist-after", Takes::Number),
    ("--no-fold-hoisted-close", Takes::Nothing),
    ("--no-fold-symmetry-breaking", Takes::Nothing),
    ("--no-rel-predicate-pushdown", Takes::Nothing),
    ("--index-order-page", Takes::Nothing),
    ("--no-index-order-page", Takes::Nothing),
    ("--composites-of-strings-alone", Takes::Nothing),
    ("--no-relationship-indexes", Takes::Nothing),
    ("--no-ordered-page-behind", Takes::Nothing),
    ("--path-estimate", Takes::Nothing),
    ("--expand-truncation", Takes::Nothing),
    ("--no-prefix-streaming", Takes::Nothing),
    ("--no-exists-semi-seek", Takes::Nothing),
    ("--no-ordered-range-seek", Takes::Nothing),
    ("--no-range-bound-window", Takes::Nothing),
    ("--no-sought-rows-from-columns", Takes::Nothing),
    ("--no-block-returns", Takes::Nothing),
    ("--no-prop-column-epoch-currency", Takes::Nothing),
    ("--no-sorted-keys", Takes::Nothing),
    ("--prop-column-restamp", Takes::Nothing),
    ("--no-prop-column-restamp", Takes::Nothing),
    ("--no-prop-column-fold", Takes::Nothing),
    ("--prop-column-budget-mb", Takes::Number),
    ("--walk-note-age-ms", Takes::Number),
    ("--no-order-peak-search", Takes::Nothing),
    ("--members-bitmap-after", Takes::Number),
    ("--adj-overlay-fold", Takes::Number),
    ("--degree-table-after", Takes::Number),
    ("--no-algo-parallel", Takes::Nothing),
    ("--no-trigram-indexes", Takes::Nothing),
    ("--no-bm25", Takes::Nothing),
    ("--no-bm25-by-default", Takes::Nothing),
    ("--fulltext-plain-words", Takes::Nothing),
    ("--no-property-seek", Takes::Nothing),
    ("--no-label-scoped-indexes", Takes::Nothing),
    ("--precision-locking", Takes::Nothing),
    ("--no-precision-locking", Takes::Nothing),
    ("--no-background-compaction", Takes::Nothing),
    ("--background-write-mb-per-sec", Takes::Number),
    ("--background-sync-mb", Takes::Number),
    ("--backup-dir", Takes::Value),
    ("--backup-every", Takes::Number),
    ("--backup-keep", Takes::Number),
    ("--backup-reserve-mb", Takes::Number),
    ("--compact-every", Takes::Number),
    ("--compact-fold-percent", Takes::Number),
    ("--no-derived-refresh", Takes::Nothing),
    ("--refresh-after-writes", Takes::Number),
    ("--refresh-pass-rows", Takes::Number),
    ("--maintenance-tick-secs", Takes::Number),
    ("--id-reservation", Takes::Number),
    ("--cdc-retain", Takes::Number),
    ("--autocommit-retries", Takes::Number),
    ("--keep-full-log", Takes::Nothing),
    ("--no-guard-exemption", Takes::Nothing),
    ("--no-constraint-epoch-cache", Takes::Nothing),
    ("--no-group-commit", Takes::Nothing),
    ("--bulk-ingest", Takes::Nothing),
];

/// The flags of `engram-server export`. `--as-of` is checked by the command,
/// which says what a commit timestamp is.
const EXPORT_FLAGS: &[(&str, Takes)] = &[
    ("--data-dir", Takes::Value),
    ("--label", Takes::Value),
    ("--out", Takes::Value),
    ("--props", Takes::Value),
    ("--as-of", Takes::Value),
    ("--format", Takes::Value),
    ("--config", Takes::Value),
];

/// The flags of `engram-server import`.
const IMPORT_FLAGS: &[(&str, Takes)] = &[
    ("--data-dir", Takes::Value),
    ("--label", Takes::Value),
    ("--in", Takes::Value),
    ("--plaintext", Takes::Nothing),
    ("--config", Takes::Value),
];

/// The flags of `engram-server backup`.
const BACKUP_FLAGS: &[(&str, Takes)] =
    &[("--data-dir", Takes::Value), ("--out", Takes::Value), ("--config", Takes::Value)];

/// The flags of `engram-server verify-backup`.
const VERIFY_BACKUP_FLAGS: &[(&str, Takes)] =
    &[
        ("--config", Takes::Value),
        ("--data-dir", Takes::Value),
        ("--figures", Takes::Nothing),
        ("--accept-unproved", Takes::Nothing),
    ];

/// The flags of `engram-server restore`. `--as-of` is checked by the
/// command, as export's is.
const RESTORE_FLAGS: &[(&str, Takes)] = &[
    ("--from", Takes::Value),
    ("--data-dir", Takes::Value),
    ("--paged-dir", Takes::Value),
    ("--wal-dir", Takes::Value),
    ("--as-of", Takes::Value),
    ("--config", Takes::Value),
    ("--accept-unproved", Takes::Nothing),
];

/// Refuse `what`'s command line, by name and with exit status 2, unless each
/// of `args` after its `leading` positional arguments (each named, as
/// `ADDR`) is one of `flags`, given once (`Takes::Values` aside) and
/// followed by what it takes (ledger L-1685;
/// [`engram_server::command_line::arguments_taken`], which the audit trail's
/// commands and `open-export` hold their own command lines to). `first` is
/// where `args[0]` stands on the command line, the program not counted, so
/// an argument the refusal does not repeat is named by its place. Asked
/// before anything is read, locked, bound or written.
fn refuse_what_is_not_taken(what: &str, args: &[String], first: usize, leading: &[&str], flags: &[(&str, Takes)]) {
    if let Err(e) = engram_server::command_line::arguments_taken(what, args, first, leading, flags) {
        eprintln!("[engram-server] {e} (--help lists what it takes)");
        exit(2);
    }
}

fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();

    // Started by the service control manager as a Windows service: the main
    // thread is the manager's dispatcher's, and this function runs again on
    // the service's own thread, where a service stop is a stop like a
    // termination signal's. Refused by name anywhere else.
    if args.iter().any(|a| a == "--service") && !engram_server::process::running_as_service() {
        if let Err(e) = engram_server::process::run_as_service(main) {
            eprintln!("[engram-server] {e}");
            exit(2);
        }
        return Ok(());
    }

    if args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{USAGE}");
        return Ok(());
    }
    if args.iter().any(|a| a == "-V" || a == "--version") {
        println!("engram-server {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    // The audit trail's operator tools, before any server flag is read:
    // they start no server.
    if args.first().is_some_and(|a| a == "audit") {
        exit(engram_server::audit::command(&args[1..]));
    }
    // The keystore ceremony, likewise: the one way a split keystore is made,
    // since a boot never deals shares (they would reach its log).
    if args.first().is_some_and(|a| a == "keystore") {
        exit(engram_server::keystore::command(&args[1..]));
    }
    // A sealed export, opened by a key holder: printed, or written to the
    // new file --out names.
    if args.first().is_some_and(|a| a == "open-export") {
        exit(engram_server::export::command_open(&args[1..]));
    }
    // The models of the built-in embedder: which there are, and whether a
    // folder is one.
    if args.first().is_some_and(|a| a == "embed-model") {
        match engram_server::built_in::command(&args[1..]) {
            Ok(said) => {
                print!("{said}");
                exit(0);
            }
            Err(e) => {
                eprintln!("[engram-server] {e}");
                exit(2);
            }
        }
    }
    match args.first().map(String::as_str) {
        Some("export") => return export_command(&args[1..]),
        Some("import") => return import_command(&args[1..]),
        Some("backup") => return backup_command(&args[1..]),
        Some("verify-backup") => return verify_backup_command(&args[1..]),
        Some("restore") => return restore_command(&args[1..]),
        _ => {}
    }
    // Every argument the server is given, held to the flags it takes before
    // any is read: one it does not take is refused by name, not passed over
    // (ledger L-1685).
    refuse_what_is_not_taken("the server", &args, 1, &["ADDR"], SERVE_FLAGS);
    // A local account's verifier, for `[[auth.local]]`. The password is read
    // from standard input, never from the command line, where every local user
    // could read it; the argon2id verifier printed is what the configuration
    // references.
    if args.iter().any(|a| a == "--hash-password") {
        let mut pw = String::new();
        std::io::stdin().read_line(&mut pw)?;
        let pw = pw.trim_end_matches(['\n', '\r']);
        if pw.is_empty() {
            eprintln!("[engram-server] --hash-password reads a password from standard input; none was given");
            exit(2);
        }
        match engram_authz::hash_password(pw, &engram_crypto::SystemKeyRng::new(), engram_authz::authn::LOCAL_KDF) {
            Ok(phc) => {
                println!("{phc}");
                return Ok(());
            }
            Err(e) => {
                eprintln!("[engram-server] could not hash the password: {e}");
                exit(1);
            }
        }
    }

    // A hand-rolled parser, deliberately: no argument-parsing crate is used.
    // It looks for each flag it knows; that every argument is one of them,
    // followed by what it takes, was asked above (`SERVE_FLAGS`), so a value
    // read here is there and a number parses.
    let value_of = |names: [&str; 2]| -> Option<String> {
        args.iter()
            .position(|a| a == names[0] || a == names[1])
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let num_of =
        |names: [&str; 2]| -> Option<usize> { value_of(names).and_then(|v| v.parse().ok()) };

    // Fix 86: the growth report's wall clock, so its lines carry the same
    // `t=<unix ms>` stamp as the maintenance lines and the stress harness's
    // level-start / slow-statement log. Every mode, not only paged: the report
    // is bolt-side and fires whatever the store shape. The bolt crate cannot
    // read a clock itself (the determinism gate), so it is handed the
    // library's (the one crate the gate lets read one).
    engram_bolt::set_wall_clock_probe(Box::new(engram_server::unix_ms));

    let addr = args
        .first()
        .filter(|a| !a.starts_with('-'))
        .cloned()
        .unwrap_or_else(|| "127.0.0.1:7687".to_string());
    let data_dir: Option<PathBuf> = value_of(["-d", "--data-dir"]).map(PathBuf::from);
    let paged_dir: Option<PathBuf> = value_of(["--paged-dir", "--paged-dir"]).map(PathBuf::from);
    let paged_cache_mb = num_of(["--paged-cache-mb", "--paged-cache-mb"])
        .unwrap_or_else(|| engram_server::auto_paged_cache_mb(num_of(["--memory-max-mb", "--memory-max-mb"])));
    if data_dir.is_some() && paged_dir.is_some() {
        // Two durability contracts cannot hold over one store: the WAL dir
        // fsyncs every acknowledged write; the paged dir persists only at seal
        // boundaries. A server claiming both would honour neither.
        eprintln!("[engram-server] --data-dir and --paged-dir are mutually exclusive: pick one.");
        exit(1);
    }

    // ── --data-dir over a PAGED directory is the one wrong-answer case ──────
    //
    // `Store::open_wal` opens one FILE. It never enumerates the directory, so
    // it cannot see `seg-<seq>.seg` and does not know it is standing on a paged
    // store. Point `--data-dir` at a paged directory whose WAL is still
    // genesis-anchored and the open SUCCEEDS: the whole log replays, every
    // segment on disk is ignored, and the server serves an empty — or worse, a
    // partial — database while reporting nothing wrong at all.
    //
    // That shape is reachable rather than theoretical. `--bulk-ingest` writes
    // through `put_unlogged`, landing rows in segments while leaving the WAL at
    // genesis, and the project's own fixture builds exactly this state
    // (`engram-store/tests/paged_wal.rs`).
    //
    // The other refusals on this path exist because "your data directory was
    // unreadable so we started empty" is how a restore gets overwritten. This
    // is the same argument for the case where nothing is unreadable and the
    // answer is still wrong.
    //
    // IT LIVES HERE, with the other argument checks, and NOT at the open site:
    // argument validation belongs before anything is acquired — before the
    // lock, and before the listener binds. `std::process::exit` does not run
    // destructors, so every refusal raised after `DirLock::acquire` lets go of
    // the lock first (`refuse_unlocking`), or the next start would take over
    // a LOCK record left by a process that never served, and report it as a
    // holder that died.
    //
    // An unreadable directory is deliberately NOT this check's business; the
    // open reports that properly with the OS error attached, so a failed
    // `read_dir` falls through rather than inventing a second diagnostic for
    // one fault.
    // `--wal-dir` keeps a PAGED store's log apart from its segments; there is
    // nothing else to keep it apart from. Checked here, with the arguments,
    // for the reason below: nothing has been acquired yet.
    let wal_dir: Option<PathBuf> = value_of(["--wal-dir", "--wal-dir"]).map(PathBuf::from);
    if wal_dir.is_some() && paged_dir.is_none() {
        eprintln!(
            "[engram-server] --wal-dir keeps a paged store's write-ahead log apart from its segments: it needs --paged-dir"
        );
        exit(2);
    }
    // `--accept-lost-log` (ledger L-2188): a recovery act, for this start
    // alone, never a setting of the configuration file. A paged store whose
    // log does not stand on the point its segments were checkpointed at is
    // refused; with this flag the segments are taken alone, every write
    // after that point is lost, the log found is set aside, and the boot
    // says so and puts it on the audit trail.
    let accept_lost_log = args.iter().any(|a| a == "--accept-lost-log");
    if accept_lost_log && paged_dir.is_none() {
        eprintln!("[engram-server] --accept-lost-log takes a paged store's segments without their log: it needs --paged-dir");
        exit(2);
    }
    // A directory whose log was kept apart is a paged store's, whether or not
    // it has spilled yet: opened resident it would read an empty log beside
    // the data and serve nothing of what the kept log holds.
    if let Some(dir) = data_dir.as_ref().filter(|d| d.join(engram_log::WAL_DIR_MARKER).exists()) {
        eprintln!(
            "[engram-server] --data-dir was given a PAGED directory: {} keeps its write-ahead log apart ({}). \
             Refusing to start. Use --paged-dir for this directory, with the --wal-dir it names.",
            dir.display(),
            engram_log::WAL_DIR_MARKER
        );
        exit(1);
    }
    if let Some((dir, Ok(rd))) = data_dir.as_ref().map(|d| (d, std::fs::read_dir(d))) {
        let mut segs: Vec<String> = rd
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("seg-") && n.ends_with(".seg"))
            .collect();
        if !segs.is_empty() {
            segs.sort();
            let shown = segs.len().min(4);
            eprintln!(
                "[engram-server] --data-dir was given a PAGED directory: {} contains {} segment \
                 file(s) ({}{}).\n\
                 Refusing to start. Resident mode reads only `engram.wal` and would ignore every \
                 one of them — serving an empty or partial database without reporting an error, \
                 which is worse than failing to start.\n\
                 Use --paged-dir for this directory.",
                dir.display(),
                segs.len(),
                segs[..shown].join(", "),
                if segs.len() > shown { ", …" } else { "" }
            );
            exit(1);
        }
    }

    let mut cfg = ServerConfig::from_env();
    cfg.wal_dir = wal_dir.as_ref().map(|w| w.display().to_string());
    // A measurement build — compiled with a switch asked for on its own
    // command line, its statements unstoppable, say — serves only when this
    // command line says it serves a measurement. Refused here, before the
    // data directory is locked or anything is written; the boot asks again,
    // under the configuration's profile, as an embedding's does (ledger
    // L-1218).
    cfg.measurement_build = args.iter().any(|a| a == "--measurement-build");
    if let Err(e) =
        engram_server::measurement_build_admitted(&engram_graph::measurement_build(), cfg.measurement_build, None)
    {
        eprintln!("[engram-server] {e}");
        exit(2);
    }
    // Engine workers scale to the compute this process has: one for each CPU
    // it may use — its affinity mask and its container's CPU quota, a
    // cgroup's on Linux and a job object's CPU rate cap on Windows. A
    // number that was given wins: `ENGRAM_SERVER_WORKERS`, and over it
    // `--workers`.
    let mut workers_from = "ENGRAM_SERVER_WORKERS";
    if std::env::var_os("ENGRAM_SERVER_WORKERS").is_none() {
        cfg.workers = engram_server::available_cpus();
        workers_from = "one per CPU available to the process";
    }
    if let Some(w) = num_of(["--workers", "--workers"]) {
        cfg.workers = w.max(1);
        workers_from = "--workers";
    }
    eprintln!("[engram-server] engine workers: {} ({workers_from})", cfg.workers);
    if let Some(n) = num_of(["--standby-workers", "--standby-workers"]) {
        cfg.standby_workers = Some(n);
    }
    eprintln!(
        "[engram-server] standby workers: {} (called past {} us of a turn while a session waits)",
        cfg.standby_workers.unwrap_or(cfg.workers),
        cfg.standby_after_us
    );
    // Before anything reads the width: the serving hint below and the
    // executor the server installs both go through the one reader.
    if let Some(w) = num_of(["--query-parallelism", "--query-parallelism"]) {
        engram_server::set_query_parallelism(w);
    }
    // ── What this server ANSWERS about the knobs a benchmark compares it on ─
    //
    // A benchmark's fairness stamp is typed on the CLIENT's command line while
    // the server is started here, by someone else, possibly on another day. So
    // a stamp can describe a server that is not running and nothing downstream
    // can tell — the harness's reporter compares two stamps for equality and
    // both can be equally wrong. Answering in HELLO closes that: a client that
    // asks this server cannot be told about a different one.
    //
    // Both numbers are the ones that are actually in circuit, not the flags
    // that were typed:
    //
    //   * a block cache exists only under `--paged-dir`. `--data-dir` and the
    //     in-memory mode are fully resident, so `--paged-cache-mb` is not in
    //     circuit and this reports `None` rather than the flag's value — a
    //     `--cache-mb 8192` stamped against a `--data-dir` run is describing a
    //     knob that is not there, which is worth SAYING rather than agreeing
    //     with.
    //   * the intra-query width is `ENGRAM_QUERY_PARALLELISM`, read through
    //     the one function that also INSTALLS it. `--workers` is the
    //     connection worker count and is reported separately, because the
    //     2026-09-08 dry run stamped `thread_cap: 6` off `--workers 6` against
    //     a server whose real width was 1.
    cfg.serving_hint = Some(engram_bolt::ServingHint {
        cache_budget_mb: paged_dir
            .as_ref()
            .and_then(|_| u32::try_from(paged_cache_mb).ok()),
        thread_cap: u32::try_from(engram_server::installed_query_parallelism()).ok(),
        workers: u32::try_from(cfg.workers).ok(),
    });
    if let Some(n) = num_of(["--auth-threads", "--auth-threads"]) {
        cfg.auth_threads = n;
    }
    if let Some(n) = num_of(["--auth-queue", "--auth-queue"]) {
        cfg.auth_queue = n;
    }
    // `--auth-threads 0` is a weakened default the boot logs and puts on the
    // audit record (`engram_server::auth_threads_weakened`), as it does for
    // the setting reached any other way.
    if let Some(m) = num_of(["--max-connections", "--max-connections"]) {
        cfg.max_connections = m.max(1);
    }
    if let Some(n) = num_of(["--resident-graphs", "--resident-graphs"]) {
        cfg.resident_graphs = n;
    }
    // ONE call, both arms, in library code a test can reach. This used to be
    // an if/else here in `main`, where nothing in the suite could see it: the
    // budget arithmetic had four tests and the decision that consumes it had
    // none, so a server could announce one budget and enforce another — which
    // it did, at SF10, for q7.
    //
    // A memory ceiling named below what the platform reports sizes the row
    // budget, and the adjacency and statement-cache budgets `serve` derives,
    // as well as the governor's ceiling below: the governor admits
    // statements, and only a budget bounds one that is running (L-1550).
    cfg.memory_max_mb = num_of(["--memory-max-mb", "--memory-max-mb"]);
    let (resolved, why) =
        engram_server::resolve_row_budget(num_of(["--row-budget", "--row-budget"]), cfg.memory_max_mb);
    cfg.row_budget = resolved;
    eprintln!("[engram-server] row budget: {why}");

    // THE MEMORY CEILING, and it is a different kind of guard from the budget
    // above. The row budget bounds one statement's materialisation between
    // samples; this bounds the PROCESS over time, by measuring the resident
    // set rather than multiplying a row count by an assumed 96 bytes. Over the
    // ceiling, new statements are REFUSED AT ONCE, with a retry time, rather
    // than queued: a statement waiting for memory waits on its worker, and
    // every session pinned to that worker would wait behind it. The refusal
    // is transient, so the client retries on its own thread while the worker
    // goes on serving everyone else.
    let (mem_ceiling, mem_why) = engram_server::resolve_memory_max(cfg.memory_max_mb);
    // No ceiling by an explicit `0`, or a ceiling this process cannot read
    // its memory to enforce (a platform other than Linux, Windows and macOS
    // with no /proc/self/statm): either is a weakened default the boot logs
    // and puts on the audit record (`engram_server::memory_ceiling_weakened`),
    // and the production profile refuses either below. One call, in library
    // code a test reaches with a reader that reads nothing.
    engram_server::govern_memory(&mut cfg, mem_ceiling);
    // Said once the governor has started, or found it cannot.
    eprintln!("[engram-server] memory ceiling: {}", engram_server::memory_ceiling_said(&mem_why, &cfg));
    if let Some(small) = engram_server::auto_small_ceiling_said(cfg.memory_max_mb) {
        eprintln!("[engram-server] {small}");
    }
    if let Some(secs) = num_of(["--range-sidecar-every-secs", "--range-sidecar-every-secs"]) {
        cfg.range_sidecar_every = (secs > 0).then(|| std::time::Duration::from_secs(secs as u64));
    }
    if let Some(secs) = num_of(["--read-timeout-secs", "--read-timeout-secs"]) {
        // The read timeout reaps a socket that has SENT nothing — which is
        // exactly what a client waiting on a long analytic query looks like.
        // The default (300 s) silently killed every LSQB query past five
        // minutes: the client saw EOF mid-response ("failed to fill whole
        // buffer") and nothing was logged server-side. 0 disables: a weakened
        // default the boot says and records (`connection_timeouts_weakened`).
        cfg.read_timeout = if secs == 0 {
            None
        } else {
            Some(std::time::Duration::from_secs(secs as u64))
        };
    }
    if let Some(n) = num_of(["--seal-after", "--seal-after"]) {
        cfg.seal_after_versions = n.max(1);
    }
    if let Some(n) = num_of(["--compact-after", "--compact-after"]) {
        cfg.compact_after_segments = n.max(2);
    }
    // The security configuration: the file's, or the secure defaults. Always
    // set on the binary's path, so no network-facing server runs the
    // embedding's permissive `None`.
    let security = match value_of(["--config", "--config"]) {
        Some(path) => match engram_server::config::SecurityConfig::load(std::path::Path::new(&path))
        {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[engram-server] {e}");
                exit(2);
            }
        },
        // With no file there is no [tls], and a bootstrap token would be
        // refused over plaintext: none is minted (ledger L-944), and the boot
        // says so below.
        None => engram_server::auth::without_a_configuration_file(),
    };
    // Where the data lives, so unlock material beside it is refused.
    let mut security = security;
    security.data_dir = data_dir.clone().or_else(|| paged_dir.clone());
    // A filesystem root is refused before it is locked: its keystore and its
    // audit trail are kept beside it, and there is no beside.
    if let Err(e) = security.check_data_dir() {
        eprintln!("[engram-server] {e}");
        exit(2);
    }
    // The trace-marker permission moved into the file (`[trace] marker`): a
    // security setting is not read from the environment. Said, not silently
    // dropped — ignoring it is the SAFE direction, but an operator who set it
    // is owed the reason their traces stopped.
    if std::env::var_os("ENGRAM_TRACE_MARKER").is_some() {
        eprintln!(
            "[engram-server] ENGRAM_TRACE_MARKER is ignored: the trace-marker permission is \
             `marker = true` under [trace] in the configuration file"
        );
    }
    // The diagnostics the `ENGRAM_TRACE_*` variables once switched on write
    // statements into this log, so under a configuration file they are the
    // file's (`[diagnostics]`) and the variables are ignored — said, for the
    // same reason as the marker's. With no file they still work, and are
    // reported with the weakened defaults below.
    for notice in security.adopt_diagnostic_variables(|v| std::env::var_os(v).is_some()) {
        eprintln!("[engram-server] {notice}");
    }
    // A keystore backup, verified without starting a server: the keystore
    // file given and the key table beside it, against the LIVE keys they must
    // cover (remediation plan M21) — the configuration's [keys], or with
    // none the keystore generated beside --data-dir — and opened with the
    // live keys' unlock material.
    if let Some(backup) = value_of(["--verify-keystore-backup", "--verify-keystore-backup"]) {
        let backup = std::path::PathBuf::from(backup);
        let keys = match (&security.keys, &security.data_dir) {
            (Some(k), _) => k.clone(),
            (None, Some(d)) => engram_server::at_rest::default_keys(d),
            (None, None) => {
                eprintln!(
                    "[engram-server] the keystore backup did NOT verify: a backup is proven against the live \
                     keys it must recover, and none are named — give --config with [keys], or --data-dir \
                     DATA for the keystore generated beside it"
                );
                exit(1);
            }
        };
        let began = engram_server::unix_ms();
        // `-`: the copy as a tar archive on standard input, kept in memory.
        let (verified, whence) = if backup.as_os_str() == "-" {
            let (keystore, table) = engram_server::at_rest::names_of(&keys);
            let verified = engram_server::key_copy::from_standard_input(&keystore, &table).and_then(|copy| {
                if copy.passed_over > 0 {
                    eprintln!(
                        "[engram-server] {} other file(s) of the archive were passed over and not kept: the unlock \
                         material used is the live keys' own",
                        copy.passed_over
                    );
                }
                engram_server::at_rest::verify_copy(&copy, &keys)
            });
            (verified, "the copy on standard input".to_string())
        } else {
            (engram_server::at_rest::verify_backup(&backup, &keys), backup.display().to_string())
        };
        match verified {
            Ok(r) => {
                println!(
                    "verified: {} live key(s) in {} realm(s) unwrap from {}{}; {} destroyed",
                    r.live,
                    r.realms,
                    whence,
                    if r.remote > 0 {
                        format!(", {} of them through OpenBao", r.remote)
                    } else {
                        String::new()
                    },
                    r.destroyed
                );
                // Only now, after every live key was found and recovered:
                // the stamp is what silences the boot's reminder.
                if let Err(e) = engram_server::at_rest::record_proof(&keys.keystore, began, &r) {
                    eprintln!(
                        "[engram-server] could not record the verification at {}: {e}",
                        engram_server::at_rest::backup_stamp(&keys.keystore).display()
                    );
                }
                return Ok(());
            }
            Err(e) => {
                eprintln!("[engram-server] the keystore backup did NOT verify: {e}");
                exit(1);
            }
        }
    }
    // A split keystore is made by `keystore init`, never by a boot (H9).
    // Refused here, before the data directory's lock and the listener, so the
    // operator runs the ceremony and boots again without a stale lock.
    if let Some(Err(e)) = security.keys.as_ref().map(engram_server::audit::no_split_keystore_at_boot) {
        eprintln!("[engram-server] {e}");
        exit(2);
    }
    // What the production profile refuses that the file's reading cannot
    // see, held to the profile here, before the data directory is locked and
    // the port bound, and refused as the profile refuses a setting of the
    // file's: by name, with status 2. The boot holds a configuration made in
    // code to each again. A production server with nowhere to keep its audit
    // trail, found from the data directory as well as the file; the bounds
    // on what one statement may take of the process (ledger L-759), which
    // are this command line's — the row budget and the memory ceiling above;
    // and no authentication threads (`--auth-threads 0`, ledger L-1373).
    //
    // And the realm share of the engine workers off: `--no-realm-worker-share`
    // is the lever `realm_worker_share = false` a library sets by name, the
    // arm the share is measured against (ledger L-1473). The boot says it as
    // a weakened default, from its one list, so nothing is said of it here.
    if args.iter().any(|a| a == "--no-realm-worker-share") {
        cfg.realm_worker_share = false;
    }
    // Two more levers a library sets by name, with their switches here
    // (ledger L-1686): audit aggregation off, the arm M28's counting is
    // measured against, and the reserve-based share of the engine workers,
    // under measurement (ledger L-1367). Each is said at boot from the one
    // list. A reserve that keeps no worker for anyone, `0` or beside the
    // share off, is refused under any profile, here as the boot refuses it.
    if args.iter().any(|a| a == "--no-audit-aggregation") {
        cfg.audit_aggregation = false;
    }
    if let Some(n) = num_of(["--realm-worker-reserve", "--realm-worker-reserve"]) {
        cfg.realm_worker_reserve = Some(n);
    }
    if let Err(e) = engram_server::realm_worker_reserve_admitted(cfg.realm_worker_reserve, cfg.realm_worker_share) {
        eprintln!("[engram-server] {e}");
        exit(2);
    }
    if let Err(e) = engram_server::audit_trail_under_the_profile(&security)
        .and_then(|()| engram_server::bounds_under_the_profile(&security, &cfg))
        .and_then(|()| engram_server::auth_threads_under_the_profile(&security, cfg.auth_threads))
        .and_then(|()| engram_server::realm_worker_share_under_the_profile(&security, cfg.realm_worker_share))
        .and_then(|()| engram_server::audit_aggregation_under_the_profile(&security, cfg.audit_aggregation))
        .and_then(|()| engram_server::realm_worker_reserve_under_the_profile(&security, cfg.realm_worker_reserve))
    {
        eprintln!("[engram-server] {e}");
        exit(2);
    }
    // What bootstrapping needs, said where a token would have been minted.
    if security.source.is_none() {
        eprintln!("[engram-server] {}", engram_server::auth::NO_CONFIGURATION_FILE_NO_TOKEN);
    }
    let security = std::sync::Arc::new(security);
    cfg.security = Some(std::sync::Arc::clone(&security));
    if args.iter().any(|a| a == "--no-tail-copyout") {
        cfg.tail_span_copyout = false;
        eprintln!(
            "[engram-server] --no-tail-copyout: a span read holds every tail shard \
             latch for the whole merge, which excludes every writer for its \
             duration (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-lazy-stale-serve") {
        cfg.lazy_stale_serve = false;
        eprintln!(
            "[engram-server] --no-lazy-stale-serve: a single-node reader that finds its adjacency table stale repairs the whole change set instead of asking whether its own node changed (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-sorted-distinct-ids") {
        cfg.sorted_distinct_ids = false;
        eprintln!(
            "[engram-server] --no-sorted-distinct-ids: the distinct ids of a chunk's rows go through a tree and are not charged, instead of being gathered in one list, sorted and charged to the statement (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-writer-column-filter") {
        cfg.writer_column_filter = false;
        eprintln!(
            "[engram-server] --no-writer-column-filter: a statement that writes reads every member of a label its MATCH walks instead of testing the members from the label's property columns first (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-rel-seed-table-ask") {
        cfg.rel_seed_table_ask = false;
        eprintln!(
            "[engram-server] --no-rel-seed-table-ask: a statement that reads every relationship of named types reads the store's whole out side for them unless a table of the types happens to be held, instead of asking for that table (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-windowed-expansion") {
        cfg.windowed_expansion = false;
        eprintln!(
            "[engram-server] --no-windowed-expansion: a fixed hop that reads only its adjacency pushes a frame for every entry of it before it completes one, instead of expanding an adjacency of more than 4,096 entries a window at a time (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-bind-at-the-breaker") {
        cfg.bind_at_the_breaker = false;
        eprintln!(
            "[engram-server] --no-bind-at-the-breaker: a stage binds everything its start is read for at its seed, for every candidate, instead of binding what only its breaker and the stages after it read for the rows that reach the breaker"
        );
    }
    if args.iter().any(|a| a == "--no-seed-filter-by-conjunct") {
        cfg.seed_filter_by_conjunct = false;
        eprintln!(
            "[engram-server] --no-seed-filter-by-conjunct: a read's seed is filtered from its label's columns by every conjunct of its WHERE over the start or by none, instead of by the conjuncts the column evaluator takes (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-list-prelude") {
        cfg.list_prelude = false;
        eprintln!(
            "[engram-server] --no-list-prelude: a list a statement's first clause collects, which the rest reads only by IN, is made by the general plan as it runs the whole, instead of first (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-hop-from-relationships") {
        cfg.hop_from_relationships = false;
        eprintln!(
            "[engram-server] --no-hop-from-relationships: a hop whose start has no label and no seek walks the labels its WHERE implies, or every node, instead of the relationships of its types where those are the smallest population (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-column-work-outside-lock") {
        cfg.column_work_outside_lock = false;
        eprintln!(
            "[engram-server] --no-column-work-outside-lock: a cached property column is lined up with its label's nodes, and one let go of is freed, under the cache's lock, and every short read and commit of the graph waits (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-wait-by-price") {
        cfg.wait_by_price = false;
        eprintln!(
            "[engram-server] --no-wait-by-price: a statement that could ask its conditions over cached columns walks their label at once where a commit publishes, instead of waiting for it as long as the walk would take (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-judged-by-batches") {
        cfg.judged_by_batches = false;
        eprintln!(
            "[engram-server] --no-judged-by-batches: the nodes of a walk that no cached column was lined up with are asked every condition one at a time, instead of a batch at a time over the walk's columns (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-distinct-by-alias") {
        cfg.distinct_by_alias = false;
        eprintln!(
            "[engram-server] --no-distinct-by-alias: a DISTINCT over a hop that is ordered by the names of its items is answered a row at a time, instead of in columns (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-few-far-ends") {
        cfg.few_far_ends = false;
        eprintln!(
            "[engram-server] --no-few-far-ends: a hop from a start its pattern leaves alone, to a small label or to nodes a key of its WHERE names, walks every relationship instead of beginning at those nodes (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-writer-clause-scan") {
        cfg.writer_clause_scan = false;
        eprintln!(
            "[engram-server] --no-writer-clause-scan: a writing clause that joins a label to its rows by an equality tests the label from its columns once a row instead of reading it once for the clause (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-bound-end-seek") {
        cfg.bound_end_seek = false;
        eprintln!(
            "[engram-server] --no-bound-end-seek: a hop whose one end its row binds, in a transaction that can write, walks every relationship of that node instead of reading the pairs of the nodes a seek names at its other end (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-undeclared-map-seek") {
        cfg.undeclared_map_seek = false;
        eprintln!(
            "[engram-server] --no-undeclared-map-seek: a writing statement's start whose map has several keys, none of them declared, walks its label instead of seeking the undeclared index of the key that names the fewest nodes (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--seal-wide-records-in-chunks") {
        cfg.seal_wide_records_in_chunks = true;
        eprintln!(
            "[engram-server] --seal-wide-records-in-chunks: a node or relationship record wider than 16 KiB is sealed at rest in chunks as segment files are written, so a read of a few of its properties opens only the chunks that hold them"
        );
    }
    if args.iter().any(|a| a == "--no-staged-conjuncts") {
        cfg.staged_conjuncts = false;
        eprintln!(
            "[engram-server] --no-staged-conjuncts: a predicate judged from a label's property columns has every conjunct evaluated over every member instead of each later conjunct only over the members the earlier ones left (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-stage-conditions-early") {
        cfg.stage_conditions_early = false;
        eprintln!(
            "[engram-server] --no-stage-conditions-early: the conditions of a later stage are asked after its last hop instead of as soon as the names they read are bound (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-adj-change-filter") {
        cfg.adj_change_filter = false;
        eprintln!(
            "[engram-server] --no-adj-change-filter: the per-node staleness question is answered under the change log's lock instead of with one atomic load (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-single-node-stale-walk") {
        cfg.single_node_stale_walk = false;
        eprintln!(
            "[engram-server] --no-single-node-stale-walk: a reader whose node changed repairs the table instead of reading its own node from the store (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--single-flight-repair") {
        cfg.single_flight_repair = true;
        eprintln!(
            "[engram-server] --single-flight-repair: readers queue on the table's build guard so a stale table is repaired once between them, and wait on one lock instead of repairing in parallel (exists for comparison, not as a setting)"
        );
    }
    if args.iter().any(|a| a == "--no-column-in-lookup") {
        cfg.column_in_lookup = false;
        eprintln!(
            "[engram-server] --no-column-in-lookup: a column of values tested with IN against a constant list that is not all strings is compared with each item, instead of looked up in the list's sorted values (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-subquery-end-gather") {
        cfg.subquery_end_gather = false;
        eprintln!(
            "[engram-server] --no-subquery-end-gather: a subquery hop over a label past the whole-label read ceiling reads one projected record per end node (exists for comparison)"
        );
    }
    if let Some(n) = num_of(["--whole-label-read-max", "--whole-label-read-max"]) {
        // 0 keeps the built-in WHOLE_LABEL_READ_MAX (262,144).
        cfg.whole_label_read_max = n as u64;
    }
    if let Some(n) = num_of(["--match-start-chunk", "--match-start-chunk"]) {
        cfg.match_start_chunk = Some(n);
        if n == 0 {
            eprintln!(
                "[engram-server] --match-start-chunk 0: a writing statement binds every start candidate at once and tests its WHERE after collecting every row, which holds every candidate row in memory (exists for comparison)"
            );
        }
    }
    if let Some(mb) = num_of(["--max-message-mb", "--max-message-mb"]) {
        // One value is stored up to a GiB (`engram_store::MAX_RECORD_BYTES`): a
        // larger message could carry nothing more that a write would take.
        if !(1..=1024).contains(&mb) {
            eprintln!("[engram-server] --max-message-mb {mb}: the largest message a client may send is 1 to 1024 MiB");
            exit(2);
        }
        cfg.max_message_bytes = mb << 20;
        eprintln!(
            "[engram-server] a client that has logged on may send a message of {mb} MiB (before its LOGON 64 KiB, as ever)"
        );
    }
    if let Some(mb) = num_of(["--wide-column-mb", "--wide-column-mb"]) {
        // 0 is a setting, not an absence: every column counts as wide.
        cfg.wide_column_mb = Some(mb);
        eprintln!("[engram-server] a page reads a property for its rows alone past a column of {mb} MiB (0 = every column)");
    }
    if let Some(n) = num_of(["--prop-column-round-members", "--prop-column-round-members"]) {
        // 0 is a setting, not an absence: one wait, then the walk.
        cfg.prop_column_round_members = Some(n);
        eprintln!("[engram-server] a read of a cached property column waits a round more for every {n} of its members (0 = one wait)");
    }
    if args.iter().any(|a| a == "--no-split-maintenance") {
        cfg.split_maintenance = false;
        eprintln!(
            "[engram-server] --no-split-maintenance: the derived refresh runs at the tail of the storage thread's loop and cannot start until a spill or a compaction returns (exists for comparison)"
        );
    }
    if let Some(n) = args
        .iter()
        .position(|a| a == "--range-fold-at")
        .and_then(|i| args.get(i + 1))
        .and_then(|v| v.parse::<usize>().ok())
    {
        cfg.range_fold_at = n;
        eprintln!("[engram-server] range-index fold threshold: {n} (0 = built-in 4096)");
    }
    if let Some(addr) = args
        .iter()
        .position(|a| a == "--metrics-addr")
        .and_then(|i| args.get(i + 1))
    {
        // Held to the plaintext rule here, before the data directory is
        // locked; the boot holds it to the rule again and reports what it
        // allows.
        if let Err(e) = engram_server::metrics_weakened(addr, Some(&*security)) {
            eprintln!("[engram-server] {e}");
            exit(2);
        }
        cfg.metrics_addr = Some(addr.clone());
    }
    // Every `--embed-provider SPEC`: built now, so one that cannot be used
    // refuses the boot rather than failing the first query that asks.
    for (i, a) in args.iter().enumerate() {
        if a != "--embed-provider" {
            continue;
        }
        let Some(spec) = args.get(i + 1) else {
            eprintln!("[engram-server] --embed-provider needs a SPEC");
            exit(2);
        };
        cfg.files_of_flags.extend(engram_server::embed::files_in_spec(spec));
        match engram_server::embed::provider_from_spec(spec) {
            Ok((name, p)) => {
                eprintln!("[engram-server] embedding provider `{name}` configured");
                cfg.embedders.push((name, std::sync::Arc::new(p)));
            }
            Err(e) => {
                eprintln!("[engram-server] --embed-provider: {e}");
                exit(2);
            }
        }
    }
    let named = |flag: &str| flag_value(&args, flag).map(String::as_str);
    let (known, own, length) = (named("--embed-builtin"), named("--embed-builtin-own"), named("--embed-builtin-length"));
    match engram_server::built_in::of_flags(known, own, length) {
        Ok(None) => {}
        Ok(Some((b, files))) if !cfg.embedders.iter().any(|(name, _)| name == engram_server::built_in::NAME) => {
            eprintln!("[engram-server] embedding provider `{}` {}", engram_server::built_in::NAME, b.said());
            cfg.files_of_flags.extend(files);
            cfg.embedders.push((engram_server::built_in::NAME.to_string(), b));
        }
        Ok(Some(_)) => {
            eprintln!("[engram-server] `{}` is the built-in embedder's name, and an --embed-provider has it", engram_server::built_in::NAME);
            exit(2);
        }
        Err(e) => {
            eprintln!("[engram-server] --embed-builtin: {e}");
            exit(2);
        }
    }
    if let Some(n) = args
        .iter()
        .position(|a| a == "--term-cache-max")
        .and_then(|i| args.get(i + 1))
        .and_then(|v| v.parse::<usize>().ok())
    {
        cfg.term_cache_max = n;
        eprintln!("[engram-server] fulltext term indexes held: {n} (0 = every one a graph declares)");
    }
    if let Some(n) = args
        .iter()
        .position(|a| a == "--statement-cache")
        .and_then(|i| args.get(i + 1))
        .and_then(|v| v.parse::<usize>().ok())
    {
        cfg.statement_cache = n;
        eprintln!(
            "[engram-server] statement cache: {n} parsed statements per tenant on each engine worker (0 = off)"
        );
    }
    if let Some(mode) = args
        .iter()
        .position(|a| a == "--statement-growth-report")
        .and_then(|i| args.get(i + 1))
    {
        (cfg.statement_growth_report, cfg.statement_growth_exact) = match mode.as_str() {
            "gated" => (true, false),
            "exact" => (true, true),
            "off" => (false, false),
            other => {
                eprintln!("[engram-server] --statement-growth-report takes gated, exact or off, not `{other}`");
                exit(2);
            }
        };
        eprintln!("[engram-server] statement growth report: {mode}");
    }
    cfg.parallel_group_fold = on_unless_refused(
        &args,
        "--parallel-group-fold",
        "--no-parallel-group-fold",
        cfg.parallel_group_fold,
    );
    if !cfg.parallel_group_fold {
        eprintln!(
            "[engram-server] --no-parallel-group-fold: every columnar group-by folds on one thread"
        );
    }
    cfg.planner_statistics = on_unless_refused(
        &args,
        "--planner-statistics",
        "--no-planner-statistics",
        cfg.planner_statistics,
    );
    if !cfg.planner_statistics {
        eprintln!(
            "[engram-server] --no-planner-statistics: inline property maps are priced as point lookups"
        );
    }
    if args.iter().any(|a| a == "--no-deferred-members-fold") {
        cfg.deferred_members_fold = false;
        eprintln!(
            "[engram-server] --no-deferred-members-fold: a reader's membership catch-up folds its overlay into a new base on the query thread, a copy of every id of the label (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-deferred-range-fold") {
        cfg.deferred_range_fold = false;
        eprintln!(
            "[engram-server] --no-deferred-range-fold: a reader's range-index catch-up folds its overlay into a new base on the query thread, one pass over every entry of the index (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--index-build-thread") {
        cfg.index_build_thread = true;
        eprintln!(
            "[engram-server] --index-build-thread: a thread of the server's builds the undeclared indexes statements seek, and goes on where the statement is stopped"
        );
    }
    if args.iter().any(|a| a == "--gathers-in-turn") {
        cfg.gathers_in_turn = true;
        eprintln!(
            "[engram-server] --gathers-in-turn: a statement waits for another's reading of a column no cache holds, and for room beside the readings in flight; at most half of the workers and standby workers together wait, and half of the workers alone while memory is short (its reclaim at work, admission narrowed, or its ceiling reached)"
        );
    }
    if args.iter().any(|a| a == "--no-adjacency-build-thread") {
        cfg.adjacency_build_thread = false;
        eprintln!(
            "[engram-server] --no-adjacency-build-thread: a reader builds an adjacency table on its query thread and other readers wait for it (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-range-fold-thread") {
        cfg.range_fold_thread = false;
        eprintln!(
            "[engram-server] --no-range-fold-thread: the maintenance refresh takes a range-index fold one step a pass (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-deferred-reader-fold") {
        cfg.deferred_reader_fold = false;
        eprintln!(
            "[engram-server] --no-deferred-reader-fold: a reader's adjacency repair folds its overlay into a new base on the query thread, one pass over every row of the table (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-unmetered-members-catch-up") {
        cfg.members_unmetered_catch_up = false;
        eprintln!(
            "[engram-server] --no-unmetered-members-catch-up: a membership catch-up the label's log covers is charged against the refresh pass's row budget and deferred when it does not fit, and a label deferred until its log overflows is rebuilt whole (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-catch-up-allowance") {
        cfg.catch_up_allowance = false;
        eprintln!(
            "[engram-server] --no-catch-up-allowance: while graphs of more than one realm are held, each realm's refresh pass takes every catch-up its labels' logs cover, and a realm of many namespaces holds a maintenance thread for all of them (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-adjacency-takes-unneeded-membership-half") {
        cfg.adjacency_takes_unneeded_membership_half = false;
        eprintln!(
            "[engram-server] --no-adjacency-takes-unneeded-membership-half: the refresh pass's adjacency repairs take half of a graph's rows even when no membership snapshot needs the other half, which then goes unspent (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-cheap-repair-pricing") {
        cfg.cheap_repair_pricing = false;
        eprintln!(
            "[engram-server] --no-cheap-repair-pricing: the maintenance refresh prices each stale table's repair by walking its whole change set under the writers' lock, once per table (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--amortised-reader-repair") {
        cfg.amortised_reader_repair = true;
        eprintln!(
            "[engram-server] --amortised-reader-repair: a single-node reader repairs a stale table up to the change log's capacity instead of declining at 8,192 rows and reading its own node from the store (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-bounded-derived-repair") {
        cfg.bounded_derived_repair = false;
        eprintln!(
            "[engram-server] --no-bounded-derived-repair: the maintenance refresh hands out its row budget first come, first served and takes one repair whole however large (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-hop-membership-contains") {
        cfg.hop_membership_contains = false;
        eprintln!(
            "[engram-server] --no-hop-membership-contains: a hop's label filter materialises the whole label per published snapshot, then binary-searches it (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-hop-count-memo") {
        cfg.hop_count_memo = false;
        eprintln!(
            "[engram-server] --no-hop-count-memo: every labelled cardinality estimate walks the smaller label again (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-agg-topk") {
        cfg.agg_topk_before_project = false;
        eprintln!(
            "[engram-server] --no-agg-topk: an ORDER BY + LIMIT over groups projects every group, then truncates (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-const-projection-fold") {
        cfg.const_projection_fold = false;
        eprintln!(
            "[engram-server] --no-const-projection-fold: `MATCH … RETURN <constants> [LIMIT]` enumerates the pattern as written (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-directed-bound-probe") {
        cfg.directed_bound_probe = false;
        eprintln!(
            "[engram-server] --no-directed-bound-probe: a directed fold close reads the row of the node being enumerated, a different row every call (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-adj-snap-memo") {
        cfg.adj_snap_memo = false;
        eprintln!(
            "[engram-server] --no-adj-snap-memo: every adjacency probe rebuilds its (tag, types) map key — a heap allocation for a typed hop — and walks the table map, once per row (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-count-fold") {
        cfg.count_fold = false;
        eprintln!(
            "[engram-server] --no-count-fold: a count(*) over a chain expands every hop instead of folding its unmaterialised suffix into a weight (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-count-fold-memo") {
        cfg.count_fold_memo = false;
        eprintln!(
            "[engram-server] --no-count-fold-memo: a var's level is recomputed per visit even when it is a pure function of the node id (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-fold-child-order") {
        cfg.fold_child_order = false;
        eprintln!(
            "[engram-server] --no-fold-child-order: a var's folded children run in pattern order rather than semijoin-first (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-count-only-reorder") {
        cfg.count_only_reorder = false;
        eprintln!(
            "[engram-server] --no-count-only-reorder: a count(*) pattern's hops run in the order written (exists for comparison)"
        );
    }
    if let Some(n) = num_of(["--fold-hoist-after", "--fold-hoist-after"]) {
        cfg.fold_hoist_after = n;
        eprintln!(
            "[engram-server] fold hoist after {n} probe(s): a close's bound row is hoisted once a binding has answered that many probes through the table (0 = on the first probe)"
        );
    }
    if args.iter().any(|a| a == "--no-fold-hoisted-close") {
        cfg.fold_hoisted_close = false;
        eprintln!(
            "[engram-server] --no-fold-hoisted-close: every fold close probes the adjacency table instead of a copy of the bound node's row (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-fold-symmetry-breaking") {
        cfg.fold_symmetry_breaking = false;
        eprintln!(
            "[engram-server] --no-fold-symmetry-breaking: a count fold enumerates every order of an interchangeable var set and multiplies nothing (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-rel-predicate-pushdown") {
        cfg.rel_predicate_pushdown = false;
    }
    cfg.index_order_page = on_unless_refused(&args, "--index-order-page", "--no-index-order-page", cfg.index_order_page);
    if args.iter().any(|a| a == "--index-order-page") {
        eprintln!("[engram-server] --index-order-page: the default now, and need not be given");
    }
    if !cfg.index_order_page {
        eprintln!(
            "[engram-server] the first page of an ORDER BY with a LIMIT is read by sorting every node, not from a declared index (--no-index-order-page, or `index_order_page = false`)"
        );
    }
    if args.iter().any(|a| a == "--composites-of-strings-alone") {
        cfg.composites_of_every_kind = false;
    }
    if args.iter().any(|a| a == "--no-relationship-indexes") {
        cfg.relationship_indexes = false;
    }
    if args.iter().any(|a| a == "--no-ordered-page-behind") {
        cfg.ordered_page_behind = false;
    }
    if args.iter().any(|a| a == "--path-estimate") {
        cfg.path_estimate = true;
    }
    if args.iter().any(|a| a == "--expand-truncation") {
        cfg.expand_truncation = true;
    }
    if args.iter().any(|a| a == "--no-prefix-streaming") {
        cfg.prefix_streaming = false;
        eprintln!(
            "[engram-server] --no-prefix-streaming: a statement the streaming pipeline refuses as a whole runs every clause on the materialising loop (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-exists-semi-seek") {
        cfg.exists_semi_seek = false;
        eprintln!(
            "[engram-server] --no-exists-semi-seek: a correlated EXISTS on a clause WHERE's AND spine runs the general matcher a row (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-ordered-range-seek") {
        cfg.ordered_range_seek = false;
        eprintln!(
            "[engram-server] --no-ordered-range-seek: a range on a declared key with an integer or a float bound is judged row by row over the label (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-range-bound-window") {
        cfg.range_bound_window = false;
        eprintln!(
            "[engram-server] --no-range-bound-window: each bound of a key bounded two or more times is probed alone (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-sought-rows-from-columns") {
        cfg.sought_rows_from_columns = false;
        eprintln!(
            "[engram-server] --no-sought-rows-from-columns: a record is read for each id a seek finds (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-block-returns") {
        cfg.block_returns = false;
        eprintln!(
            "[engram-server] --no-block-returns: the block cache keeps no sampled record of the blocks it lets go of and reads again"
        );
    }
    if args.iter().any(|a| a == "--no-sorted-keys") {
        cfg.sorted_keys = false;
        eprintln!("[engram-server] --no-sorted-keys: distinct and joined rows are found by a tree (exists for comparison)");
    }
    if args.iter().any(|a| a == "--no-prop-column-epoch-currency") {
        cfg.prop_column_epoch_currency = false;
        eprintln!(
            "[engram-server] --no-prop-column-epoch-currency: any commit retires every cached property column (exists for comparison)"
        );
    }
    cfg.prop_column_restamp =
        on_unless_refused(&args, "--prop-column-restamp", "--no-prop-column-restamp", cfg.prop_column_restamp);
    if args.iter().any(|a| a == "--prop-column-restamp") {
        eprintln!("[engram-server] --prop-column-restamp: the default now, and need not be given");
    }
    if !cfg.prop_column_restamp {
        eprintln!(
            "[engram-server] any commit retires the cached property columns whose property has no change log (--no-prop-column-restamp, or `prop_column_restamp = false`)"
        );
    }
    if args.iter().any(|a| a == "--no-prop-column-fold") {
        cfg.prop_column_fold = false;
        eprintln!(
            "[engram-server] --no-prop-column-fold: a commit that touched a cached property column's label or property retires the column (exists for comparison)"
        );
    }
    if let Some(mb) = num_of(["--prop-column-budget-mb", "--prop-column-budget-mb"]) {
        // 0 is a setting, not an absence: it turns the cache off.
        cfg.prop_column_budget_mb = Some(mb);
        eprintln!("[engram-server] property column cache budget: {mb} MiB (0 = off)");
    }
    let cache_in_circuit = paged_dir.as_ref().map(|_| paged_cache_mb);
    eprintln!("[engram-server] {}", engram_server::kept_for_speed_said(cache_in_circuit, &cfg));
    if let Some(ms) = num_of(["--walk-note-age-ms", "--walk-note-age-ms"]) {
        // 0 is a setting, not an absence: no note is kept.
        cfg.walk_note_age_ms = Some(ms as u64);
        eprintln!("[engram-server] walk note age: {ms} ms (0 = no note kept)");
    }
    if args.iter().any(|a| a == "--no-order-peak-search") {
        cfg.order_peak_search = false;
        eprintln!(
            "[engram-server] --no-order-peak-search: the count-only reorder keeps its greedy order, which scores only the immediate step (exists for comparison)"
        );
    }
    if let Some(n) = num_of(["--members-bitmap-after", "--members-bitmap-after"]) {
        cfg.members_bitmap_after = n;
        eprintln!(
            "[engram-server] membership base answered from a presence bitmap after {n} probes (0 = never)"
        );
    }
    if let Some(n) = num_of(["--adj-overlay-fold", "--adj-overlay-fold"]) {
        cfg.adj_overlay_fold = n;
        eprintln!("[engram-server] adjacency overlay folds past {n} rows (0 = every repair)");
    }
    if let Some(n) = num_of(["--degree-table-after", "--degree-table-after"]) {
        cfg.degree_table_after = n as u64;
        eprintln!(
            "[engram-server] degree/adjacency table admission after {n} probes per epoch (0 = admit immediately)"
        );
    }
    if args.iter().any(|a| a == "--no-algo-parallel") {
        cfg.algo_parallel = false;
        eprintln!(
            "[engram-server] --no-algo-parallel: every graph algorithm runs its fixpoint on the calling thread; the scores are bit-identical either way (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-trigram-indexes") {
        cfg.trigram_indexes = false;
        eprintln!(
            "[engram-server] --no-trigram-indexes: `=~`, CONTAINS, STARTS WITH and ENDS WITH scan their label instead of seeking a declared trigram index (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-bm25") {
        cfg.bm25_scoring = false;
        eprintln!(
            "[engram-server] --no-bm25: a BM25 fulltext index is answered by a scan that computes the same scores, not by its term index (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-bm25-by-default") {
        cfg.bm25_by_default = false;
        eprintln!(
            "[engram-server] --no-bm25-by-default: a newly created fulltext index is stamped for term-frequency scoring; existing indexes keep the scoring in their catalogue row"
        );
    }
    if args.iter().any(|a| a == "--fulltext-plain-words") {
        cfg.fulltext_query_language = false;
        eprintln!(
            "[engram-server] --fulltext-plain-words: a full-text query under Neo4j's names is read as plain words; AND, NOT, quotes and other signs of the query language mean nothing in it"
        );
    }
    if args.iter().any(|a| a == "--no-property-seek") {
        cfg.property_seek = false;
        eprintln!(
            "[engram-server] --no-property-seek: an anchored MATCH scans its label instead of seeking a property range index (exists for comparison)"
        );
    }
    if args.iter().any(|a| a == "--no-label-scoped-indexes") {
        cfg.label_scoped_indexes = false;
        eprintln!(
            "[engram-server] --no-label-scoped-indexes: a property index covers the whole partition rather than the label it is declared on (exists for comparison)"
        );
    }
    cfg.precision_locking = on_unless_refused(
        &args,
        "--precision-locking",
        "--no-precision-locking",
        cfg.precision_locking,
    );
    if !cfg.precision_locking {
        eprintln!(
            "[engram-server] --no-precision-locking: isolation is read committed \
             with read-set validation; a phantom is not detected"
        );
    }
    if args.iter().any(|a| a == "--no-background-compaction") {
        cfg.background_compaction = false;
        eprintln!(
            "[engram-server] --no-background-compaction: a paged compaction runs on the \
             maintenance thread, and nothing spills until it returns (exists for comparison)"
        );
    }
    if let Some(n) = num_of(["--background-write-mb-per-sec", "--background-write-mb-per-sec"]) {
        cfg.background_write_mb_per_sec = u32::try_from(n).unwrap_or(u32::MAX);
        if n == 0 {
            eprintln!(
                "[engram-server] --background-write-mb-per-sec 0: a spilled segment, a compacted segment and the derived sidecar a compaction persists are written unpaced, at the volume's full rate"
            );
        }
    }
    if let Some(n) = num_of(["--background-sync-mb", "--background-sync-mb"]) {
        cfg.background_sync_mb = u32::try_from(n).unwrap_or(u32::MAX);
        if n == 0 {
            eprintln!(
                "[engram-server] --background-sync-mb 0: a compacted segment and a persisted sidecar are synced only at their end, and the WAL's sync can queue behind all of one"
            );
        }
    }
    // Backups of the paged store on a schedule (ledger L-2377). Refused
    // here, with the other arguments, before anything is locked or bound: a
    // period under a minute, none kept, a directory that is not absolute or
    // lies inside the store's directory or its log's own, no paged store,
    // or no authentication, whose administration the schedule runs under.
    // `BACKUP STORE` refuses such a place at each backup, and a round would
    // find it only once it ran. The boot asks the same again, and says the
    // schedule it starts, with when its first round is due.
    let backup_dir: Option<PathBuf> = value_of(["--backup-dir", "--backup-dir"]).map(PathBuf::from);
    let backup_every = num_of(["--backup-every", "--backup-every"]);
    let backup_keep = num_of(["--backup-keep", "--backup-keep"]);
    let backup_reserve = num_of(["--backup-reserve-mb", "--backup-reserve-mb"]);
    if backup_dir.is_none() && (backup_every.is_some() || backup_keep.is_some()) {
        eprintln!(
            "[engram-server] --backup-every and --backup-keep shape the backup schedule --backup-dir starts: they need --backup-dir"
        );
        exit(2);
    }
    // A `BACKUP STORE`'s reserve too, schedule or none.
    if let Some(n) = backup_reserve {
        cfg.backup_reserve_mb = Some(n as u64);
    }
    if let Some(dir) = backup_dir {
        if let Some(n) = backup_every {
            cfg.backup_every_secs = n as u64;
        }
        if let Some(n) = backup_keep {
            cfg.backup_keep = u32::try_from(n).unwrap_or(u32::MAX);
        }
        if let Err(e) = engram_server::backup_schedule_admitted(
            Some(dir.as_path()),
            cfg.backup_every_secs,
            cfg.backup_keep,
            paged_dir.as_deref(),
            wal_dir.as_deref(),
            Some(&*security),
        ) {
            eprintln!("[engram-server] {e}");
            exit(2);
        }
        cfg.backup_dir = Some(dir);
    }
    if let Some(n) = num_of(["--compact-fold-percent", "--compact-fold-percent"]) {
        cfg.compact_fold_percent = u32::try_from(n).unwrap_or(u32::MAX);
        if n == 0 {
            eprintln!("[engram-server] --compact-fold-percent 0: every paged compaction rewrites the whole store");
        }
    }
    if let Some(n) = num_of(["--compact-every", "--compact-every"]) {
        // Every lever gets a flag the day it lands. `set_guard_put_put_exempt`
        // was worth 3.7x on rel-hub and shipped with none, which is how a
        // mechanism that can cost 3x of write throughput stayed out of an
        // operator's reach through a whole measurement campaign.
        cfg.compact_max_interval = Some(std::time::Duration::from_secs(n.max(1) as u64));
        eprintln!("[engram-server] paged compaction cadence floor: {n}s");
    }
    if args.iter().any(|a| a == "--no-derived-refresh") {
        // The A/B arm for the maintenance refresh. It shipped with no way to
        // reach it from an operator's hands, which is how a 2-3x write
        // regression reached a measurement unnoticed: the refresh runs every
        // `refresh_after_writes` STAMPS (~2,700 Bolt statements, ~0.5 s under
        // load) and each pass repairs derived structures over the whole
        // corpus, so on a large store it stalls the writers it is meant to
        // spare. Off, the next reader pays the rebuild instead.
        cfg.derived_refresh = false;
        eprintln!(
            "[engram-server] --no-derived-refresh: the maintenance thread refreshes no \
             derived structure; the next reader that needs one brings it up to date \
             (exists for comparison, not for production)"
        );
    }
    if let Some(n) = num_of(["--refresh-after-writes", "--refresh-after-writes"]) {
        // Commit-clock STAMPS, not statements (a Bolt write statement is ~3).
        // 0 means refresh on the tick only.
        cfg.refresh_after_writes = n as u64;
    }
    if let Some(n) = num_of(["--refresh-pass-rows", "--refresh-pass-rows"]) {
        // 0 = unbounded, the pre-budget behaviour.
        cfg.refresh_pass_rows = n;
    }
    if let Some(n) = num_of(["--maintenance-tick-secs", "--maintenance-tick-secs"]) {
        cfg.maintenance_tick = std::time::Duration::from_secs((n as u64).max(1));
    }
    if let Some(n) = num_of(["--id-reservation", "--id-reservation"]) {
        // 0 or 1 = one LOGGED counter write per entity (the pre-reservation
        // behaviour and the A/B arm). Larger reserves a range, so `alloc` is
        // held across a durable put once per N ids instead of once per id.
        cfg.id_reservation = n;
    }
    if let Some(n) = args
        .iter()
        .position(|a| a == "--cdc-retain")
        .and_then(|i| args.get(i + 1))
        .and_then(|v| v.parse::<u64>().ok())
    {
        cfg.cdc_retain = n;
        eprintln!("[engram-server] change feed window: the last {n} commit-log entries stay in memory across a seal");
    }
    if let Some(n) = num_of(["--autocommit-retries", "--autocommit-retries"]) {
        // A whole number, as every number here is: one past what the field
        // holds is as many re-runs as it holds, not passed over.
        cfg.autocommit_retries = u32::try_from(n).unwrap_or(u32::MAX);
    }
    if args.iter().any(|a| a == "--keep-full-log") {
        // The in-memory commit log is retained for the process lifetime unless
        // the maintenance thread releases it at a seal. Keep it whole when a
        // consumer of it needs history further back than the change feed's
        // window (`--cdc-retain`) — the change feed's procedures, reading it
        // through `Store::log_range_of` and `Store::log_range`, or a
        // replication read (`Store::log_tail`) — since the server cannot know
        // such a consumer's position.
        cfg.truncate_log_at_seal = false;
        eprintln!(
            "[engram-server] --keep-full-log: the whole in-memory commit log is \
             retained, ~150 B per version and growing with the corpus; needed only \
             by a change-feed (db.cdc.query) or replication consumer that reads \
             further back than the last seal"
        );
    }
    if args.iter().any(|a| a == "--no-guard-exemption") {
        // The A/B arm for RC1. Worth 3.7x on the `rel-hub` shape (1,425 ->
        // 16,539 across 1->8 clients, where it had been 0.76x — going
        // BACKWARDS), and until now it was reachable only from a test. A
        // mechanism that large with no operator-facing switch is how the
        // derived-refresh regression stayed invisible: nobody could turn it
        // off to see what it cost.
        cfg.guard_put_put_exempt = false;
        eprintln!(
            "[engram-server] --no-guard-exemption: two relationship writes \
             touching one node abort each other (exists for comparison, not for \
             production)"
        );
    }
    if args.iter().any(|a| a == "--no-constraint-epoch-cache") {
        cfg.constraint_epoch_cache = false;
        eprintln!(
            "[engram-server] --no-constraint-epoch-cache: every constrained write \
             re-probes the schema-epoch key, which is absent until the first \
             constraint DDL, across every sealed segment (exists for comparison, \
             not for production)"
        );
    }
    if args.iter().any(|a| a == "--no-group-commit") {
        cfg.group_commit = false;
        eprintln!(
            "[engram-server] --no-group-commit: one fsync per write instead of one \
             per batch of requests (exists for comparison, not for production)"
        );
    }
    if args.iter().any(|a| a == "--bulk-ingest") {
        if data_dir.is_some() {
            // The WAL's contract is that replay restores every acknowledged
            // write; bulk writes never reach the log, so a WAL directory
            // served in bulk mode would replay to a partial database.
            eprintln!("[engram-server] --bulk-ingest cannot be combined with --data-dir.");
            exit(1);
        }
        // The commit log is retained in memory for the process lifetime and
        // never truncated by the server; under a load it is ~150 B per
        // version and grows with the corpus — the term that put a paged SF1
        // load at ~17 GB. Bulk mode writes through `put_unlogged`, so the
        // log never holds the corpus. It must go through the resolver's
        // hook: the serving graph is built there, not in `make_store`.
        //
        // Serialisable autocommit is switched off with it: that path runs
        // every write statement inside a store transaction whose commit
        // appends to the log regardless of the graph's bulk flag, so with
        // it on the flag would change nothing over Bolt — a loader is one
        // client, and the OCC re-run exists for concurrent hot-key writers.
        cfg.configure_graph = Some(std::sync::Arc::new(|g: &engram_graph::Graph| {
            g.set_bulk_ingest(true)
                .expect("entering bulk-ingest mode has no failure path");
            g.set_serialisable_autocommit(false);
        }));
        eprintln!(
            "[engram-server] BULK INGEST ON: writes skip the commit log (durability by \
             re-ingest, NOT by replay), ids reserve in ranges of 4096, autocommit is not \
             serialisable. Load with one writer: two at once can store one value twice, a \
             uniqueness constraint notwithstanding. Restart without --bulk-ingest to serve normally."
        );
    }

    // LOCK THE DATA DIRECTORY FIRST — before the port is bound.
    //
    // Two servers on one data directory both append to the same WAL and
    // interleave their records, leaving a hash chain no recovery can verify,
    // after both have already acknowledged writes.
    //
    // Before the BIND, not merely before serving: a second server that binds
    // and then refuses has, for that moment, taken the port from the one that
    // legitimately holds the data — which during a restart race is exactly when
    // it happens, and turns a clean refusal into an outage.
    //
    // Held until the process stops: handed to the serve, which releases it
    // once the database it served has stopped and nothing that could write
    // is running. Every refusal before that releases it as it exits
    // (`refuse_unlocking`); a return or an unwind drops it.
    //
    // The paged dir is locked for the same reasons: two spillers write the
    // same `seg-<seq>.seg` names over each other's files.
    let lock = match data_dir.as_ref().or(paged_dir.as_ref()) {
        Some(dir) => match engram_store::dirlock::DirLock::acquire(
            dir,
            &format!("pid {}", std::process::id()),
        ) {
            Ok(l) => {
                // Taken over from a holder that died: the kernel had let go
                // of its lock, which only a process's end does.
                if let Some(prev) = l.replaced() {
                    eprintln!(
                        "[engram-server] NOTICE: the data directory's lock left by {prev} was taken over: that \
                         process ended without letting go, and holds it no longer"
                    );
                }
                Some(l)
            }
            Err(e) => {
                eprintln!("[engram-server] {e}");
                exit(1);
            }
        },
        // No data directory means no durable state to protect.
        None => None,
    };
    // A paged store's write-ahead log, placed before anything is served. A
    // log directory apart from the segments is locked as they are: two
    // databases logging into one directory would replay each other's
    // records, and held, as the data directory's lock is, until the serve
    // releases it. Then `place_wal` refuses an open that would leave the log
    // behind or take another database's (see `engram_log::placement`). A
    // refusal releases the locks first: `exit` runs no destructors.
    let (wal_lock, paged_wal) = match paged_dir.as_ref() {
        Some(dir) => {
            let apart = wal_dir.as_ref().filter(|w| {
                let _ = std::fs::create_dir_all(w);
                match (std::fs::canonicalize(w), std::fs::canonicalize(dir)) {
                    (Ok(a), Ok(b)) => a != b,
                    _ => true,
                }
            });
            let wal_lock = match apart {
                Some(w) => match engram_store::dirlock::DirLock::acquire(w, &format!("pid {}", std::process::id())) {
                    Ok(l) => {
                        // Said as the data directory's is: a process ended
                        // without letting its log directory go.
                        if let Some(prev) = l.replaced() {
                            eprintln!(
                                "[engram-server] NOTICE: the log directory's lock left by {prev} was taken over: \
                                 that process ended without letting go, and holds it no longer"
                            );
                        }
                        Some(l)
                    }
                    Err(e) => {
                        eprintln!("[engram-server] the log directory: {e}");
                        refuse_unlocking(lock, None, 1);
                    }
                },
                None => None,
            };
            match engram_log::place_wal(dir, wal_dir.as_deref()) {
                Ok(p) => (wal_lock, Some(p)),
                Err(e) => {
                    eprintln!("[engram-server] {e}");
                    refuse_unlocking(lock, wal_lock, 1);
                }
            }
        }
        None => (None, None),
    };

    let listener = TcpListener::bind(&addr)?;
    let local = listener.local_addr()?;
    // Refused BEFORE anything is served: plaintext off loopback, unless the
    // file allowed it.
    if let Err(e) = security.check_bind(local) {
        eprintln!("[engram-server] {e}");
        refuse_unlocking(lock, wal_lock, 2);
    }
    // A stop by signal closes the audit trail first, so its last records are
    // beaconed: installed before the trail opens, and before anything is
    // served.
    if let Err(e) = engram_server::stop_on_termination_signals() {
        eprintln!(
            "[engram-server] WARNING: termination signals cannot be caught ({e}): a stop by SIGTERM or \
             SIGINT ends the process where it stands, and publishes no last audit beacon"
        );
    }
    // `listening on` is said once the boot is done and the listener accepts
    // (`engram_server::process::serve_until_stopped`, ledger L-1631), not
    // here: a script that waits for the line takes the server to be ready,
    // and a boot refused below must not have said it.
    //
    // The effective configuration, said at boot: where it came from, its
    // profile and digest (security plan §1.1). Every default it weakens is
    // said by the boot, from the one list its audit record carries
    // (remediation plan M33): the configuration's own, and what the boot
    // finds — the keys, the beacons, the row budget, the read timeout.
    eprintln!(
        "[engram-server] configuration: {} (profile {}, digest {})",
        security
            .source
            .as_ref()
            .map_or("built-in secure defaults".to_string(), |p| p.display().to_string()),
        security.profile.name(),
        security.digest()
    );

    // ENCRYPTION AT REST, decided before any store opens: the key ring must
    // exist before the first value is replayed or written. A directory that
    // was encrypted and is now asked to serve in plaintext is refused here.
    let at_rest = match data_dir.as_ref().or(paged_dir.as_ref()) {
        None => None,
        Some(dir) => {
            std::fs::create_dir_all(dir)?;
            // With the log directory, whose filesystem unlock material is
            // refused on as the data's is; a --data-dir directory's log,
            // which is never checkpointed, as its own (ledger L-798).
            let decided = if data_dir.is_some() {
                engram_server::at_rest::prepare_resident(&security, dir)
            } else {
                engram_server::at_rest::prepare_with_log_dir(&security, dir, wal_dir.as_deref())
            };
            match decided {
                Ok(d) => {
                    for n in &d.notices {
                        eprintln!("[engram-server] NOTICE: {n}");
                    }
                    if d.at_rest.is_some() && !d.held_plaintext {
                        eprintln!(
                            "[engram-server] encryption at rest: ON for {} — every value is sealed \
                             in the WAL and in every segment file",
                            dir.display()
                        );
                    }
                    d.at_rest
                }
                Err(e) => {
                    eprintln!("[engram-server] {e}");
                    refuse_unlocking(lock, wal_lock, 2);
                }
            }
        }
    };

    if let Some(dir) = paged_dir {
        // `open_paged_dir` read_dirs the directory, so it must exist. The lock
        // above already created it, but the open must not depend on lock order.
        std::fs::create_dir_all(&dir)?;
        // Opened HERE, not in `make_store`: the server needs the SAME cache
        // handle the store reads through, so every later spill shares the one
        // budget rather than minting its own.
        //
        // WITH ITS WAL. A paged store used to be durable only at seal
        // boundaries — the unsealed tail died with the process, and the
        // pod's preStop checkpoint was the only thing standing between an
        // acknowledged write and its loss — while the WAL lived in the
        // resident `--data-dir` mode alone: capacity and durability were
        // two modes. `DIR/engram.wal` now fronts the tail: replayed on open,
        // appended and fsync'd before every acknowledgement, checkpointed
        // behind every spill. With `--wal-dir` it is kept there instead,
        // placed above.
        let wal = paged_wal.clone().unwrap_or_else(|| dir.join(engram_log::WAL_FILE));
        engram_graph::Graph::give_the_store_its_keys();
        let (store, cache) = match Store::open_paged_dir_with_wal_opts(
            &dir,
            paged_cache_mb << 20,
            &wal,
            at_rest,
            engram_store::PagedLogOpen { accept_lost_log },
        ) {
            Ok(v) => v,
            // Said whole, and nothing served: the log the segments stand on
            // is not the one found (ledger L-2188).
            Err(e @ (engram_store::OpenPagedWalError::LogNotTheSegments(_)
            | engram_store::OpenPagedWalError::Point(_))) => {
                eprintln!("[engram-server] REFUSED: {e}");
                refuse_unlocking(lock, wal_lock, 1);
            }
            Err(e) => panic!(
                "cannot open the paged directory: {e}\n\
                     Refusing to start empty over a paged directory that was requested — \
                     starting empty here would look like an empty database rather than a \
                     failed open."
            ),
        };
        match store.lost_log() {
            Some(lost) => eprintln!(
                "[engram-server] WARNING: --accept-lost-log: the segments of {} were taken ALONE. Every write \
                 committed after commit time {} and not in a segment is LOST (the lost log held record {} on). {}",
                dir.display(),
                lost.point.segments_upto,
                lost.point.anchor.first_seq,
                match &lost.set_aside {
                    Some(p) => format!(
                        "The log found in its place ({} record(s) from record {}) is kept as {}.",
                        lost.found_records,
                        lost.found_first_seq,
                        p.display()
                    ),
                    None => "No log was found in its place.".to_string(),
                }
            ),
            None if accept_lost_log => eprintln!(
                "[engram-server] --accept-lost-log was given and not needed: the log stands on the point the \
                 segments were checkpointed at, and was taken whole. Start without it."
            ),
            None => {}
        }
        // The range-index files stamped above the clock the replay recovered,
        // removed before anything is committed (ledger L-2225): the server's
        // open is a writable one, and a later start must not adopt one over
        // the commits this process stamps at or below it.
        store.remove_index_files_ahead_of_its_clock();
        // What the open did with the range-index sidecars it found (ledger
        // L-2225): a file not loaded here is one no warm adopts or refuses.
        let sidecars = store.index_sidecars_at_open();
        if sidecars.found > 0 {
            eprintln!("[engram-server] range-index sidecars at the open: {sidecars}");
        }
        // An opt-in is complete once the store has adopted what the directory
        // held: only now is the one-way marker written (remediation plan M20).
        if let Some(ar) = store.at_rest() {
            if let Err(e) = engram_server::at_rest::complete_opt_in(&dir, ar) {
                eprintln!("[engram-server] {e}");
                // The store is closed before the lock goes: nothing writes
                // under a released lock.
                drop(store);
                refuse_unlocking(lock, wal_lock, 2);
            }
        }
        // What the open replayed, and what is on disk: an open that moved
        // the clock past an earlier build's file seals what it replayed,
        // which then is neither in the tail nor on disk (ledger L-1948).
        eprintln!(
            "[engram-server] paged: {} — cache {paged_cache_mb} MiB, {} segment(s) on disk; \
             durable: {} fronts the tail ({} version(s) replayed).",
            dir.display(),
            store.segment_count() - store.resident_segment_count(),
            wal.display(),
            store.records_replayed_at_open()
        );
        cfg.paged_dir = Some(dir);
        // Fix 85 (instrument): a statement's resident-set growth report names
        // the block cache's share of it, so a cold fill is not read as a leak.
        let probe_cache = std::sync::Arc::clone(&cache);
        engram_bolt::set_resident_cache_probe(Box::new(move || probe_cache.resident_bytes()));
        cfg.paged_spill_cache = Some(cache);
        return serve(listener, move || (store, Realm(1), Namespace(1)), cfg, lock, wal_lock);
    }

    match data_dir {
        Some(dir) => {
            // The directory is already locked, above, before the bind.
            //
            let wal = dir.join("engram.wal");
            let marked = dir.clone();
            eprintln!("[engram-server] durable: {}", wal.display());
            // The store is opened by the boot, so the open — and any refusal —
            // happens there. A refusal must take the process down rather than
            // silently fall back to memory: "your data directory was
            // unreadable so we started empty" is how a restore gets
            // overwritten. It unwinds through the serve, which drops the lock.
            serve(
                listener,
                move || match Store::open_wal_with(&wal, at_rest) {
                    Ok(s) => {
                        // An opt-in is complete once the store has adopted what
                        // the directory held: only now is the marker written.
                        if let Some(ar) = s.at_rest() {
                            if let Err(e) = engram_server::at_rest::complete_opt_in(&marked, ar) {
                                panic!("cannot finish opting {} in to encryption at rest: {e}", marked.display());
                            }
                        }
                        (s, Realm(1), Namespace(1))
                    }
                    Err(e) => panic!(
                        "cannot open the data directory: {e}\n\
                         Refusing to start in-memory over a data directory that was requested — \
                         starting empty here would look like an empty database rather than a \
                         failed open."
                    ),
                },
                cfg,
                lock,
                wal_lock,
            )
        }
        None => {
            eprintln!(
                "[engram-server] WARNING: in-memory only — a restart LOSES ALL DATA. \
                 Pass --data-dir DIR for durability."
            );
            serve(listener, || (Store::new(), Realm(1), Namespace(1)), cfg, lock, wal_lock)
        }
    }
}
