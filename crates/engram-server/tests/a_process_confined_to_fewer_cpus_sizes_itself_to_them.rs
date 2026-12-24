#![allow(clippy::disallowed_methods)]
//! A server confined to fewer CPUs than the machine has sizes its engine
//! workers, its query width, its hand-off spin and its maintenance pool to
//! the CPUs it may use (ledger L-1725).
//!
//! An operator confines a process with its affinity mask: `start /affinity`
//! on Windows, `taskset` on Linux, or a service manager or container runtime
//! that sets one. The standard library's count reads the mask on Linux and
//! not on Windows, where it is the processors of the process's group whatever
//! the mask says: under `start /affinity 3` it was 32 on a 32-CPU machine,
//! for a process that could run on 2. A server sized so runs 32 engine
//! workers and a query width of 32 on two cores. So each test here runs
//! itself again under a mask, of CPUs 0 and 1 or of CPU 0 alone, the way an
//! operator would, and the child says what the server sizes itself to there.
//!
//! (A job object's CPU limits, which a container runtime sets on Windows, are
//! tested beside the reader that reads them, `src/process_cpus_windows.rs`:
//! putting a process in a job takes calls this file may not make.)

/// Set in the child a test starts: which half of it this process is.
const CHILD: &str = "ENGRAM_TEST_CPU_AFFINITY_CHILD";

/// The test run under a mask of CPUs 0 and 1.
const ON_TWO: &str = "under_an_affinity_mask_the_workers_and_the_query_width_are_the_masks_cpus";

/// The test run under a mask of CPU 0 alone.
const ON_ONE: &str = "on_one_cpu_the_hand_off_spin_is_off_whatever_was_asked";

/// The hand-off spin each child asks for: the default, which spins.
const ASKED_SPIN: u32 = engram_server::control::DEFAULT_HANDOFF_SPIN;

/// What a child says of what the server sizes by its CPUs, a line each, for
/// its parent to read: every one of the counts `available_cpus` sizes.
fn say_what_the_server_sizes() {
    println!("CHILD cpus {}", engram_server::available_cpus());
    println!("CHILD workers {}", engram_server::default_workers());
    println!("CHILD config workers {}", engram_server::ServerConfig::default().workers);
    println!("CHILD query width {}", engram_server::installed_query_parallelism());
    let control = engram_server::control::Control::new();
    println!("CHILD spin limit {}", control.spin_limit());
    control.set_handoff_spin(ASKED_SPIN);
    println!("CHILD hand-off spin {}", control.handoff_spin());
    println!("CHILD maintenance pool threads {}", engram_server::maintenance_pool_threads());
}

/// Run the test `name` again in a child confined to the CPUs of `mask` (`3`
/// is CPUs 0 and 1, `1` is CPU 0), as an operator confines a process, and
/// return what it printed; `None` where this platform has no way to confine
/// one from outside.
fn in_a_child_on(mask: u32, name: &str) -> Option<String> {
    let exe = std::env::current_exe().expect("this test's own executable");
    let mut command;
    if cfg!(windows) {
        // `start` names the mask in hexadecimal. `/B` keeps the child on this
        // console's handles, so its output comes back through the pipe, and
        // `/WAIT` holds `cmd` until it ends.
        command = std::process::Command::new("cmd");
        raw_args(
            &mut command,
            &format!(
                "/C start \"\" /B /WAIT /AFFINITY {mask:x} \"{}\" --exact {name} --nocapture --test-threads 1",
                exe.display()
            ),
        );
    } else if cfg!(target_os = "linux") {
        if std::process::Command::new("taskset").arg("--version").output().is_err() {
            return None;
        }
        command = std::process::Command::new("taskset");
        command.arg(format!("{mask:#x}")).arg(&exe).args(["--exact", name, "--nocapture", "--test-threads", "1"]);
    } else {
        // macOS has no affinity mask: a thread's affinity there is a hint.
        return None;
    }
    // The width is the environment's when the variable is set: the child is to
    // say the default.
    command.env(CHILD, "1").env_remove("ENGRAM_QUERY_PARALLELISM");
    let out = command.output().expect("the child starts");
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "the child failed:\n{said}\n{}", String::from_utf8_lossy(&out.stderr));
    Some(said)
}

/// `cmd`'s command line, as it is written: `cmd` parses its own, not by the
/// rules the standard library quotes arguments for.
#[cfg(windows)]
fn raw_args(command: &mut std::process::Command, line: &str) {
    use std::os::windows::process::CommandExt;
    command.raw_arg(line);
}

#[cfg(not(windows))]
fn raw_args(_: &mut std::process::Command, _: &str) {
    unreachable!("only Windows starts its child through cmd");
}

/// What the child said of its `what`.
fn line(said: &str, what: &str) -> String {
    said.lines()
        .find_map(|l| l.trim_end().split_once(&format!("CHILD {what} ")).map(|(_, v)| v.to_string()))
        .unwrap_or_else(|| panic!("the child said nothing of its {what}; it said:\n{said}"))
}

/// Under an affinity mask of CPUs 0 and 1 the server counts two CPUs, and
/// sizes to them what it sizes by that count: its engine workers, the
/// configuration's default workers and the width one statement may use, two
/// each; the threads that may spin for a hand-off at once, half of them; the
/// spin itself, kept as asked, since two CPUs are enough for one thread to
/// spin while another answers; and its maintenance pool's threads, a quarter
/// of them and at least two, so two. On a machine of three CPUs or more, so
/// the mask is narrower than the machine; the pool, on one of twelve or
/// more, where a quarter of the machine's count is more than two.
#[test]
fn under_an_affinity_mask_the_workers_and_the_query_width_are_the_masks_cpus() {
    if std::env::var_os(CHILD).is_some() {
        say_what_the_server_sizes();
        return;
    }
    let machine = std::thread::available_parallelism().map_or(1, usize::from);
    if machine < 3 {
        println!("{machine} CPU(s): a mask of two would not confine this process; nothing tested");
        return;
    }
    let Some(said) = in_a_child_on(0x3, ON_TWO) else {
        println!("this platform confines no process to CPUs from outside; nothing tested");
        return;
    };
    let asked = ASKED_SPIN.to_string();
    let mut sized = vec![
        ("cpus", "2"),
        ("workers", "2"),
        ("config workers", "2"),
        ("query width", "2"),
        ("spin limit", "1"),
        ("hand-off spin", asked.as_str()),
    ];
    if machine >= 12 {
        sized.push(("maintenance pool threads", "2"));
    } else {
        println!("{machine} CPUs: a pool sized by the machine would be two threads too; the pool is not tested");
    }
    for (what, expected) in sized {
        assert_eq!(
            line(&said, what),
            expected,
            "a process confined to CPUs 0 and 1 of this machine's {machine} sizes its {what} by those two, to \
             {expected}; the child said:\n{said}"
        );
    }
}

/// Under an affinity mask of CPU 0 alone the server counts one CPU, and its
/// hand-off spin is off, whatever was asked: a spinning thread waits for
/// another to answer, and on one CPU that thread cannot run while it spins,
/// so every look is taken from the answer. (Two CPUs keep the spin as asked,
/// above.) On a machine of two CPUs or more, so the mask is narrower than the
/// machine.
#[test]
fn on_one_cpu_the_hand_off_spin_is_off_whatever_was_asked() {
    if std::env::var_os(CHILD).is_some() {
        say_what_the_server_sizes();
        return;
    }
    let machine = std::thread::available_parallelism().map_or(1, usize::from);
    if machine < 2 {
        println!("{machine} CPU: a mask of one would not confine this process; nothing tested");
        return;
    }
    let Some(said) = in_a_child_on(0x1, ON_ONE) else {
        println!("this platform confines no process to CPUs from outside; nothing tested");
        return;
    };
    for (what, expected) in [("cpus", "1"), ("workers", "1"), ("spin limit", "1"), ("hand-off spin", "0")] {
        assert_eq!(
            line(&said, what),
            expected,
            "a process confined to CPU 0 of this machine's {machine}, asked for a hand-off spin of {ASKED_SPIN} \
             look(s), sizes its {what} by that one, to {expected}; the child said:\n{said}"
        );
    }
}
