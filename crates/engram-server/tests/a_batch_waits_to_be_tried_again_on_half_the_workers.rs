//! A server says on how many of its workers a batch may wait to be tried again
//! (`CALL { .. } IN TRANSACTIONS ON ERROR RETRY`), whatever its settings: with
//! every worker asleep nobody answers.
#![allow(clippy::disallowed_methods)]

use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;

use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::SecurityConfig;
use engram_store::Store;
use engram_test_tls::pki;

#[test]
fn a_server_with_no_setting_of_it_has_the_bound() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr").to_string();
    let sec = SecurityConfig::parse(&pki().unauthenticated_config()).expect("the test configuration parses");
    let cfg = ServerConfig {
        security: Some(Arc::new(sec)),
        workers: 5,
        standby_workers: Some(4),
        ..ServerConfig::default()
    };
    assert!(!cfg.gathers_in_turn && !cfg.index_build_thread, "the premise: the default");
    std::thread::spawn(move || {
        let _ = engram_server::run_server_with_config(listener, || (Store::new(), Realm(1), Namespace(1)), cfg);
    });
    let mut client = (0..50).find_map(|_| engram_test_tls::connect(&addr).ok()).expect("the server is reachable");
    assert_eq!(client.run("RETURN 1 AS one").expect("answered"), 1);
    let may = engram_graph::counters::STATEMENTS_MAY_WAIT.load(SeqCst);
    assert_eq!(may, 4, "batches may wait to be tried again on more than half of nine workers, or on fewer");
}
