#![allow(clippy::disallowed_methods)] // The test runs itself again, in an environment of its own.
//! WHAT IS ASKED ON THIS MACHINE GOES BY NO PROXY. An embedding service on this
//! machine is asked over plain `http`: by the proxy the environment names the
//! texts and the key would leave it in clear. One asked over `https` may be
//! reached by it, sealed.

use std::process::Command;
use std::time::Duration;

use engram_server::embed::{ProviderSettings, agent_for};

const AGAIN: &str = "RUN_AGAIN_BEHIND_A_PROXY";

#[test]
fn what_is_asked_on_this_machine_goes_by_no_proxy() {
    if std::env::var_os(AGAIN).is_none() {
        let ran = Command::new(std::env::current_exe().expect("this test's binary"))
            .args(["--exact", "what_is_asked_on_this_machine_goes_by_no_proxy", "--nocapture"])
            .env(AGAIN, "1")
            .env("ALL_PROXY", "http://127.0.0.1:9")
            .output()
            .expect("it runs again");
        let said = String::from_utf8_lossy(&ran.stdout).into_owned() + &String::from_utf8_lossy(&ran.stderr);
        assert!(ran.status.success() && said.contains("1 passed"), "{said}");
        return;
    }
    let here = ProviderSettings {
        name: "p".into(),
        url: "http://127.0.0.1:9/v1".into(),
        space: "s@1".into(),
        model: "m".into(),
        ca_pem: None,
        timeout: Duration::from_secs(1),
        batch_max: 1,
        max_inflight: 1,
        rate_per_sec: 1.0,
    };
    let told = ureq::Agent::config_builder().build();
    assert!(told.proxy().is_some(), "THE CONTROL: the client takes no proxy from the environment");
    let agent = agent_for(&here).expect("a service on this machine");
    assert!(agent.config().proxy().is_none(), "a text for this machine goes by a proxy");
}
