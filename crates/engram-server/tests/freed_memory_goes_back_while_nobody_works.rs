//! Memory freed by the last piece of work goes back to the platform while nobody works.
//!
//! On the server's allocator, with real memory read from the kernel: blocks of 128 MiB are
//! written and freed, and the process then does nothing. They still stand in its memory after
//! the allocator's second has passed, since no thread comes by to hand them back. Asked for
//! as the memory reclaim asks once a second, they are gone as the asking's thread ends.
#![cfg(all(target_os = "linux", target_env = "musl"))]
#![allow(clippy::disallowed_methods)]

use std::time::Duration;

use engram_server::handed_back::HandedBack;

/// The allocator the server binary runs on.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

const MIB: usize = 1024 * 1024;

/// The process's anonymous memory, in MiB.
fn stands() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").expect("the process's status");
    let line = status.lines().find_map(|l| l.strip_prefix("RssAnon:")).expect("a line of anonymous memory");
    line.split_whitespace().next().and_then(|kb| kb.parse::<usize>().ok()).expect("a count of kB") / 1024
}

#[test]
fn what_the_last_work_freed_is_handed_back_when_asked_for() {
    let before = stands();
    let blocks: Vec<Vec<u8>> = (0..4).map(|_| vec![1u8; 128 * MIB]).collect();
    let held = stands().saturating_sub(before);
    assert!(std::hint::black_box(&blocks).len() == 4 && held >= 500, "the fixture: 512 MiB written show as {held}");
    drop(blocks);
    std::thread::sleep(Duration::from_millis(1_500));
    let freed = stands().saturating_sub(before);
    assert!(freed >= 400, "the fixture: of 512 MiB freed, {freed} still stand with nobody at work");
    let mut asked = HandedBack::default();
    asked.ask();
    assert!(asked.ended(), "the fixture: no thread was started");
    let left = stands().saturating_sub(before);
    assert!(left <= 64, "asked for a second and a half after they were freed, {left} MiB of 512 still stand");
}
