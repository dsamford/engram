//! With no `--memory-max-mb`, the memory ceiling is the memory the host gives
//! the process, on every platform the server enforces one on.
//!
//! On Linux that is the smallest cgroup limit on the process's own cgroup or
//! any above it, or the machine's `MemTotal`, whichever is lower. Windows and
//! macOS read
//! neither, and the ceiling there was
//! an assumed 8 GiB whatever the machine had. While no governor could read
//! the process's memory on either, the assumption sized only the derived
//! budgets; once one could (ledger L-1462), it was enforced: a server under
//! default flags refused every new statement once it held about 7.2 GiB, on
//! a 128 GiB host as on an 8 GiB one, and `CALL engram.checkpoint()` skipped
//! its derived drain above 4 GiB (ledger L-1463).
//!
//! So the default comes from the host there too: on Windows the memory limit
//! of the job object the process is in, else the physical memory; on macOS
//! the physical memory (`hw.memsize`). The job object's limit, which these
//! tests cannot set without a foreign call, is tested where the call is
//! written (`process_memory_windows.rs`). Here the host's figure is asked of
//! the host's own tools, through no code of the server's, and the default
//! ceiling, the row and adjacency budgets derived from it, and the
//! checkpoint's drain are each held to it.

use engram_server::{
    ServerConfig, auto_adj_table_max_entries, auto_row_budget, auto_statement_cache_bytes, budget_memory_named,
    derive_adj_table_max_entries, derive_row_budget, derive_statement_cache_bytes, derived_drain_has_headroom,
    govern_memory, resolve_memory_max, resolve_row_budget,
};

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

/// The memory the host gives this process, and the word the server's
/// account of its source must carry, asked the way an operator would ask it.
/// `None` on a platform the server enforces no ceiling on.
fn the_hosts_memory() -> Option<(u64, &'static str)> {
    if cfg!(windows) {
        // The physical memory Windows has to give, in KiB: the figure Task
        // Manager and `systeminfo` show, read through WMI.
        let kib = run(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", "(Get-CimInstance Win32_OperatingSystem).TotalVisibleMemorySize"],
        );
        Some((kib * 1024, "physical memory"))
    } else if cfg!(target_os = "macos") {
        Some((run("sysctl", &["-n", "hw.memsize"]), "hw.memsize"))
    } else if cfg!(target_os = "linux") {
        // What `cat` shows an operator, in the order the server reads it:
        // for the cgroup `/proc/self/cgroup` names and each one above it, up
        // to the mount's root, the smallest cgroup v2 limit, else the
        // smallest cgroup v1 limit below its "unlimited" sentinel; or the
        // machine's total where that is lower, or no limit is set. A limit
        // on the process's own cgroup, or a parent's, binds it as much as the
        // root's (ledger L-1692), and one above the machine's memory is one
        // the process cannot reach (ledger L-1786).
        let read = |p: &str| std::fs::read_to_string(p).ok();
        let meminfo = read("/proc/meminfo").expect("Linux has /proc/meminfo");
        let kib: u64 = meminfo
            .lines()
            .find_map(|l| l.strip_prefix("MemTotal:"))
            .and_then(|rest| rest.split_whitespace().next()?.parse().ok())
            .expect("/proc/meminfo says MemTotal");
        let total = kib * 1024;
        let below_total = |limit: u64, source: &'static str| {
            if total < limit {
                (total, "MemTotal")
            } else {
                (limit, source)
            }
        };
        let cgroups = read("/proc/self/cgroup").unwrap_or_default();
        let smallest = |mount: &str, cgroup: Option<&str>, file: &str| -> Option<u64> {
            let mut dir = format!("{mount}{}", cgroup.unwrap_or("").trim().trim_end_matches('/'));
            let mut least: Option<u64> = None;
            loop {
                let limit = read(&format!("{dir}/{file}")).and_then(|s| s.trim().parse::<u64>().ok());
                if let Some(v) = limit.filter(|&v| v < 1 << 62) {
                    least = Some(least.map_or(v, |l| l.min(v)));
                }
                if dir.len() <= mount.len() {
                    return least;
                }
                dir.truncate(dir.rfind('/').unwrap_or(0).max(mount.len()));
            }
        };
        let v2 = cgroups.lines().find_map(|l| l.strip_prefix("0::"));
        if let Some(v) = smallest("/sys/fs/cgroup", v2, "memory.max") {
            return Some(below_total(v, "cgroup-v2"));
        }
        let v1 = cgroups.lines().find_map(|l| {
            let mut fields = l.splitn(3, ':');
            let (_, controllers, path) = (fields.next()?, fields.next()?, fields.next()?);
            controllers.split(',').any(|c| c == "memory").then_some(path)
        });
        if let Some(v) = smallest("/sys/fs/cgroup/memory", v1, "memory.limit_in_bytes") {
            return Some(below_total(v, "cgroup-v1"));
        }
        Some((total, "MemTotal"))
    } else {
        None
    }
}

/// A number a host's tool printed, whole, on a line of its own.
fn run(program: &str, args: &[&str]) -> u64 {
    let out = std::process::Command::new(program)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("{program} {args:?} could not be run: {e}"));
    let text = String::from_utf8_lossy(&out.stdout);
    text.trim()
        .parse()
        .unwrap_or_else(|e| panic!("{program} {args:?} printed {text:?}, not a number ({e}); stderr: {}",
            String::from_utf8_lossy(&out.stderr)))
}

/// Says so where the adjacency entry budget sized from `named` and the one
/// sized from `may_use`, the platform's figure, are the same: its floor of
/// 64 M entries (`ADJ_TABLE_MAX_ENTRIES`), which any figure of 24 GiB or
/// less derives. On a host that lets the process use no more, a check that
/// the budget was sized from the figure named passes whichever it was sized
/// from, so a pass there says nothing of the rule; the row and
/// statement-cache budgets, which have no floor at the 3 GiB these tests
/// name, tell the two apart on any host above it.
fn say_if_the_adjacency_budget_tells_nothing_apart(named: u64, may_use: u64, said: &str) {
    let from_named = derive_adj_table_max_entries(named);
    if from_named == derive_adj_table_max_entries(may_use) {
        eprintln!(
            "this process may use {} MiB ({said}), and at 24 GiB or less the adjacency entry budget is its floor \
             of {from_named} entries whether sized from the {} MiB named or from that: its check cannot tell them \
             apart here, and the row and statement-cache budgets' checks hold the rule",
            may_use / MIB,
            named / MIB
        );
    }
}

/// Whether the server took its ceiling from a job object's memory limit,
/// which a process can be put under (a service manager, a container, a CI
/// runner) and these tests cannot see from outside.
fn under_a_job_limit(why: &str) -> bool {
    cfg!(windows) && why.contains("job object")
}

#[test]
fn with_no_flag_the_ceiling_is_the_memory_the_host_gives_the_process() {
    let Some((host, source)) = the_hosts_memory() else {
        return;
    };
    let (ceiling, why) = resolve_memory_max(None);
    let ceiling = ceiling.expect("a default ceiling exists, and is not unlimited");
    assert!(
        !why.contains("assumed"),
        "on Linux, Windows and macOS the host says how much memory the process may use, and the default \
         ceiling is that, not an assumption: {why}"
    );
    if under_a_job_limit(&why) {
        eprintln!("this process is under a job object's memory limit, which is its ceiling: {why}");
        return;
    }
    assert_eq!(
        ceiling,
        host,
        "the default ceiling is the host's {} MiB ({source}), and the boot said: {why}",
        host / MIB
    );
    assert!(why.contains(source), "the boot names where the ceiling came from ({source}): {why}");
}

/// The row budget and the adjacency entry budget are derived from the same
/// figure, so they follow the host with the ceiling: on a 128 GiB host the
/// row budget is about 358M rows, where an assumed 8 GiB derived 22M.
#[test]
fn the_row_and_adjacency_budgets_follow_the_hosts_memory() {
    let Some((host, source)) = the_hosts_memory() else {
        return;
    };
    let (rows, why) = auto_row_budget(None);
    if under_a_job_limit(&why) {
        return;
    }
    assert_eq!(
        rows as u64,
        derive_row_budget(host),
        "the row budget is derived from the host's {} MiB ({source}): {why}",
        host / MIB
    );
    assert!(why.contains(source), "the row budget's account names the ceiling's source ({source}): {why}");
    assert_eq!(
        auto_adj_table_max_entries(None),
        derive_adj_table_max_entries(host),
        "the adjacency entry budget a served graph is given is derived from the host's {} MiB ({source})",
        host / MIB
    );
}

/// A ceiling named below the memory the process may use (`--memory-max-mb`),
/// as under a Windows job enclosing the process's own, whose lower limit
/// Windows does not report (ledger L-1550), sizes every budget sized from
/// memory, not only the governor's ceiling. The governor refuses new
/// statements; it never stops one running, and a statement admitted under
/// budgets sized from the host's figure could allocate far past the named
/// ceiling between two samples, until an allocation failed. On a 128 GiB
/// host with `--memory-max-mb 3072` the row budget is 8.4M rows, not 358M;
/// the adjacency entry budget is its floor, not 358M entries; the statement
/// caches hold 48 MiB, not 2 GiB. (On a host of 24 GiB or less the
/// adjacency entry budget is its floor either way.) An explicit
/// `--row-budget` still wins, and no ceiling (`0`), or one named above the
/// host's figure, sizes nothing larger than the host's figure does.
#[test]
fn a_ceiling_named_below_the_hosts_memory_sizes_every_budget_sized_from_memory() {
    const NAMED_MB: usize = 3072;
    let named = NAMED_MB as u64 * MIB;
    if the_hosts_memory().is_none() {
        return;
    }
    let (may_use, said) = resolve_memory_max(None);
    let may_use = may_use.expect("a default ceiling exists, and is not unlimited");
    if may_use <= named {
        eprintln!("this process may use {} MiB ({said}), no more than the {NAMED_MB} MiB named", may_use / MIB);
        return;
    }
    let (rows, why) = resolve_row_budget(None, Some(NAMED_MB));
    assert_eq!(
        rows,
        usize::try_from(derive_row_budget(named)).ok(),
        "with --memory-max-mb {NAMED_MB}, below the {} MiB the process may use ({said}), the row budget is \
         derived from the ceiling named: {why}",
        may_use / MIB
    );
    assert!(
        why.contains(&format!("{NAMED_MB} MiB")) && why.contains("--memory-max-mb"),
        "the row budget's account says it was sized from the ceiling named: {why}"
    );
    say_if_the_adjacency_budget_tells_nothing_apart(named, may_use, &said);
    assert_eq!(
        auto_adj_table_max_entries(Some(NAMED_MB)),
        derive_adj_table_max_entries(named),
        "with --memory-max-mb {NAMED_MB} the adjacency entry budget is derived from the ceiling named, not the \
         {} MiB of {said}",
        may_use / MIB
    );
    assert_eq!(
        auto_statement_cache_bytes(Some(NAMED_MB)),
        derive_statement_cache_bytes(named),
        "with --memory-max-mb {NAMED_MB} the statement caches' budget is derived from the ceiling named, not the \
         {} MiB of {said}",
        may_use / MIB
    );
    assert_eq!(
        resolve_row_budget(Some(5_000_000), Some(NAMED_MB)).0,
        Some(5_000_000),
        "an explicit --row-budget wins over one derived from the ceiling named"
    );
    let above = usize::try_from(may_use / MIB * 2).expect("a ceiling in MiB fits a usize");
    for (memory_max_mb, what) in [(Some(0), "no ceiling (0)"), (Some(above), "a ceiling above the host's figure")] {
        assert_eq!(
            resolve_row_budget(None, memory_max_mb).0,
            resolve_row_budget(None, None).0,
            "{what} sizes the row budget from the host's figure"
        );
        assert_eq!(auto_adj_table_max_entries(memory_max_mb), auto_adj_table_max_entries(None), "{what}");
        assert_eq!(auto_statement_cache_bytes(memory_max_mb), auto_statement_cache_bytes(None), "{what}");
    }
}

/// An embedded database runs no memory governor and has no
/// `--memory-max-mb`, so the memory its budgets are sized from is named by a
/// setting of its own, `budget_memory_mb` (ledger L-1696): under a Windows
/// job enclosing the process's own, whose lower limit Windows does not
/// report, or beside other databases in one process. Set by name, as a
/// library and the C library set it, it sizes what the boot sizes from a
/// lower `--memory-max-mb`: the adjacency entry budget the graphs held
/// divide, which a host's default graph is handed whole, and the budget its
/// workers' statement caches are given together, each read from the host
/// the boot made. Named at or above the platform's figure, it sizes nothing
/// larger, and `0`, which names no memory, is refused by name.
#[test]
fn the_memory_named_for_the_budgets_sizes_a_hosts_adjacency_and_statement_cache_budgets() {
    use engram_key::{Namespace, Realm};
    use engram_server::host::{Host, HostOptions};
    const NAMED_MB: usize = 3072;
    let named = NAMED_MB as u64 * MIB;
    if the_hosts_memory().is_none() {
        return;
    }
    let (may_use, said) = resolve_memory_max(None);
    let may_use = may_use.expect("a default ceiling exists, and is not unlimited");
    if may_use <= named {
        eprintln!("this process may use {} MiB ({said}), no more than the {NAMED_MB} MiB named", may_use / MIB);
        return;
    }
    // What a host booted with `budget_memory_mb` at `value` divides: the
    // adjacency entry budget its default graph was handed, and the budget
    // its workers' statement caches were given.
    let held = |value: &str| {
        let mut cfg = ServerConfig { workers: 1, ..ServerConfig::default() };
        engram_server::levers::set(&mut cfg, "budget_memory_mb", value)
            .unwrap_or_else(|e| panic!("an embedded database names the memory its budgets are sized from by name: {e}"));
        let host = Host::start(|| (engram_store::Store::new(), Realm(1), Namespace(1)), cfg, HostOptions::default())
            .expect("the host boots");
        let adjacency: Vec<usize> = host.graphs().iter().map(|g| g.adj_table_max_entries()).collect();
        let statement_caches = host.statement_cache_budget();
        let report = host.shutdown(std::time::Duration::from_secs(5));
        assert!(report.still_running.is_empty(), "{report:?}");
        (adjacency, statement_caches)
    };
    let (adjacency, statement_caches) = held(&NAMED_MB.to_string());
    say_if_the_adjacency_budget_tells_nothing_apart(named, may_use, &said);
    assert_eq!(
        adjacency,
        vec![usize::try_from(derive_adj_table_max_entries(named)).expect("fits")],
        "with budget_memory_mb = {NAMED_MB}, below the {} MiB the process may use ({said}), the default graph's \
         adjacency entry budget is derived from the memory named",
        may_use / MIB
    );
    assert_eq!(
        statement_caches,
        Some(derive_statement_cache_bytes(named)),
        "with budget_memory_mb = {NAMED_MB}, below the {} MiB the process may use ({said}), the budget the boot \
         gave the workers' statement caches is derived from the memory named",
        may_use / MIB
    );
    let (adjacency, statement_caches) = held("none");
    assert_eq!(
        adjacency,
        vec![usize::try_from(auto_adj_table_max_entries(None)).expect("fits")],
        "with none named the default graph's adjacency entry budget is derived from the platform's figure"
    );
    assert_eq!(
        statement_caches,
        Some(auto_statement_cache_bytes(None)),
        "with none named the statement caches' budget is derived from the platform's figure"
    );
    // Beside --memory-max-mb the smaller is used, and `0` there names none.
    let mut cfg = ServerConfig::default();
    engram_server::levers::set(&mut cfg, "budget_memory_mb", &NAMED_MB.to_string()).expect("a setting");
    assert_eq!(budget_memory_named(&cfg), Some(NAMED_MB));
    cfg.memory_max_mb = Some(2048);
    assert_eq!(budget_memory_named(&cfg), Some(2048), "the binary's lower ceiling");
    cfg.memory_max_mb = Some(0);
    assert_eq!(budget_memory_named(&cfg), Some(NAMED_MB), "no ceiling named by --memory-max-mb 0");
    // Named above the platform's figure, it sizes nothing larger.
    let above = usize::try_from(may_use / MIB * 2).expect("a figure in MiB fits a usize");
    engram_server::levers::set(&mut cfg, "budget_memory_mb", &above.to_string()).expect("a setting");
    assert_eq!(auto_adj_table_max_entries(budget_memory_named(&cfg)), auto_adj_table_max_entries(None));
    assert_eq!(auto_statement_cache_bytes(budget_memory_named(&cfg)), auto_statement_cache_bytes(None));
    // `0` names no memory: the boot refuses it by name rather than sizing
    // every budget from the platform's figure while the setting says less.
    let mut cfg = ServerConfig { workers: 1, ..ServerConfig::default() };
    engram_server::levers::set(&mut cfg, "budget_memory_mb", "0").expect("a value of the setting's kind");
    let Err(refused) =
        Host::start(|| (engram_store::Store::new(), Realm(1), Namespace(1)), cfg, HostOptions::default())
    else {
        panic!("budget_memory_mb = 0 is refused at the boot");
    };
    assert!(refused.to_string().contains("budget_memory_mb = 0"), "refused by name: {refused}");
}

/// `CALL engram.checkpoint()` drains the derived structures only while the
/// process holds at most half the ceiling the governor published. Booted as
/// the binary boots with no flag, the governor publishes the host's ceiling,
/// so a process holding 5 GiB, over half of the 8 GiB once assumed on
/// Windows and macOS, still drains on any host with more than 10 GiB.
#[test]
fn the_checkpoints_derived_drain_has_the_hosts_headroom() {
    let Some((host, source)) = the_hosts_memory() else {
        return;
    };
    let mut cfg = ServerConfig::default();
    let (ceiling, why) = resolve_memory_max(None);
    govern_memory(&mut cfg, ceiling);
    assert!(!cfg.memory_ceiling_unenforced, "this process can enforce its ceiling: {why}");
    if under_a_job_limit(&why) {
        return;
    }
    let max_mb = engram_graph::interp::MEMORY_MAX_MB.load(std::sync::atomic::Ordering::Relaxed);
    let held_mb = 5 * GIB / MIB;
    if host > 2 * 5 * GIB {
        assert!(
            derived_drain_has_headroom(held_mb, max_mb),
            "a process holding {held_mb} MiB on a host of {} MiB ({source}) skips the checkpoint's derived drain \
             against the governor's {max_mb} MiB: {why}",
            host / MIB
        );
    } else {
        eprintln!("this host has {} MiB, so 5 GiB is over half of it and the drain is skipped", host / MIB);
    }
    assert_eq!(max_mb, host / MIB, "the governor publishes the host's ceiling ({source}): {why}");
}
