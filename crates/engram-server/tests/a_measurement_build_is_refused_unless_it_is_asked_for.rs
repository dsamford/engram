#![allow(clippy::disallowed_methods)]
//! A build asked for a measurement switch on its command line — `cargo build
//! -p engram-server --features engram-graph/no-cancel-checkpoints` — is one
//! the manifests cannot hold, and it serves statements nothing can stop: not
//! their timeout, not a RESET, not their client going away. So a boot refuses
//! to serve a build that holds a switch changing it by being on
//! (`engram_graph::measurement_build`), naming each switch and how a
//! measurement asks for one. Told it serves a measurement
//! (`measurement_build = true`, `--measurement-build`), it serves, and says so
//! at boot and on the audit trail's configuration record as a weakened
//! default; the production profile refuses it even then.
//!
//! This test's own build holds no such switch, and none may be put in a
//! dependency table for it, so the decision is driven here with the switch a
//! measurement build reports, and the boot itself with a switch the test says
//! the build holds (`engram_graph::pretend_measurement_switch_for_test`): a
//! boot that stopped asking, or asked after it opened its store, fails here.
//! The boot is shown to admit this build with the setting either way. The
//! switch's own build was booted by hand, before and after the refusal
//! (`follow-ups.md`, P-test-hooks-fenced).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use engram_key::{Namespace, Realm};
use engram_server::ServerConfig;
use engram_server::config::{Profile, SecurityConfig};
use engram_server::host::{Host, HostOptions};
use engram_store::Store;

/// The checkpoint switch, as a build with it on reports it.
const CHECKPOINTS: engram_graph::MeasurementSwitch = (
    "no-cancel-checkpoints",
    "every cancellation checkpoint compiled out: no statement can be stopped",
);

/// The weakened default an admitted measurement build is said as begins so.
const SAID: &str = "measurement build";

#[test]
fn a_measurement_build_is_refused_by_name_unless_it_is_asked_for() {
    let defaults = SecurityConfig::default();
    for sec in [None, Some(&defaults)] {
        let refused = match engram_server::measurement_build_admitted(&[CHECKPOINTS], false, sec) {
            Ok(said) => panic!(
                "a build with the checkpoints compiled out was admitted with no measurement asked for \
                 (security configured: {}): {said:?}",
                sec.is_some()
            ),
            Err(e) => e.to_string(),
        };
        assert!(
            refused.contains("no-cancel-checkpoints") && refused.contains("no statement can be stopped"),
            "the refusal does not name the switch and what it does: {refused}"
        );
        assert!(
            refused.contains("--measurement-build") && refused.contains("measurement_build = true"),
            "the refusal does not say how a measurement asks for the build: {refused}"
        );
    }

    // Asked for, it serves, and is said as the weakened default it is.
    let said = engram_server::measurement_build_admitted(&[CHECKPOINTS], true, Some(&defaults))
        .expect("a measurement build that was asked for serves")
        .expect("and is said as a weakened default");
    assert!(
        said.starts_with(SAID) && said.contains("no-cancel-checkpoints") && said.contains("never a deployment"),
        "the weakened default does not name the build: {said}"
    );

    // The production profile refuses it, asked for or not.
    let production = SecurityConfig {
        profile: Profile::Production,
        ..SecurityConfig::default()
    };
    let refused = engram_server::measurement_build_admitted(&[CHECKPOINTS], true, Some(&production))
        .expect_err("the production profile served a measurement build")
        .to_string();
    assert!(
        refused.contains("profile = \"production\" refuses measurement_build = true")
            && refused.contains("no-cancel-checkpoints"),
        "the production profile's refusal does not name the setting and the switch: {refused}"
    );

    // No switch: nothing to refuse and nothing to say, asked for or not.
    for admitted in [false, true] {
        for sec in [None, Some(&defaults), Some(&production)] {
            assert_eq!(
                engram_server::measurement_build_admitted(&[], admitted, sec).expect("a build with no switch serves"),
                None,
                "a build with no switch was said as a measurement build (asked for: {admitted})"
            );
        }
    }
}

/// The suite's own build is no measurement build: it boots with the setting
/// off, as every database does, and with it on, set by name as the library's
/// `Options::set`, its environment and the C library set it, and says
/// neither.
#[test]
fn this_build_is_no_measurement_build_and_boots_with_the_setting_either_way() {
    assert_eq!(
        engram_graph::measurement_build(),
        Vec::<engram_graph::MeasurementSwitch>::new(),
        "the test build holds a measurement switch, which no dependency table may turn on"
    );
    for on in ["false", "true"] {
        let mut cfg = ServerConfig::default();
        engram_server::levers::set(&mut cfg, "measurement_build", on).expect("measurement_build is a setting by name");
        assert_eq!(cfg.measurement_build, on == "true", "the setting did not reach the configuration");
        let host = Host::start(|| (Store::new(), Realm(1), Namespace(1)), cfg, HostOptions::default())
            .expect("a build with no measurement switch boots");
        let said: Vec<&String> = host.weakened().iter().filter(|w| w.starts_with(SAID)).collect();
        host.shutdown(Duration::from_secs(10));
        assert!(said.is_empty(), "a build with no measurement switch said {said:?} (measurement_build = {on})");
    }
}

/// A switch no build is compiled with, which this test says its build holds.
const PRETENDED: engram_graph::MeasurementSwitch = ("pretended-switch", "a switch this test says the build holds");

/// Has this thread's build report [`PRETENDED`] for as long as it is held.
struct Pretending;

impl Pretending {
    fn new() -> Pretending {
        engram_graph::pretend_measurement_switch_for_test(Some(PRETENDED));
        Pretending
    }
}

impl Drop for Pretending {
    fn drop(&mut self) {
        engram_graph::pretend_measurement_switch_for_test(None);
    }
}

/// A boot of a build that holds a measurement switch refuses it by name
/// before it opens its store, unless it is told it serves a measurement, and
/// the production profile refuses it even then; told so, it boots, and its
/// one list of weakened defaults names the build.
#[test]
fn a_boot_refuses_a_measurement_build_by_name_before_it_opens_its_store() {
    let _pretending = Pretending::new();
    assert_eq!(engram_graph::measurement_build(), vec![PRETENDED], "the build does not report the pretended switch");
    let production = SecurityConfig {
        profile: Profile::Production,
        ..SecurityConfig::default()
    };
    for (admitted, sec, said) in [
        (false, None, "pass --measurement-build"),
        (false, Some(SecurityConfig::default()), "pass --measurement-build"),
        (true, Some(production), "profile = \"production\" refuses measurement_build = true"),
    ] {
        let opened = Arc::new(AtomicBool::new(false));
        let o = Arc::clone(&opened);
        let cfg = ServerConfig {
            measurement_build: admitted,
            security: sec.map(Arc::new),
            ..ServerConfig::default()
        };
        let refused = Host::start(
            move || {
                o.store(true, Ordering::SeqCst);
                (Store::new(), Realm(1), Namespace(1))
            },
            cfg,
            HostOptions::default(),
        )
        .expect_err("a boot served a measurement build it should have refused")
        .to_string();
        assert!(
            refused.contains("pretended-switch") && refused.contains("a switch this test says the build holds"),
            "the boot's refusal does not name the switch and what it does: {refused}"
        );
        assert!(refused.contains(said), "the boot's refusal does not say {said:?}: {refused}");
        assert!(
            !opened.load(Ordering::SeqCst),
            "the boot opened its store before it refused the measurement build (measurement_build = {admitted})"
        );
    }

    // Told it serves a measurement, it boots, and says what it is.
    let cfg = ServerConfig {
        measurement_build: true,
        ..ServerConfig::default()
    };
    let host = Host::start(|| (Store::new(), Realm(1), Namespace(1)), cfg, HostOptions::default())
        .expect("a measurement build that was asked for boots");
    let said: Vec<String> = host.weakened().iter().filter(|w| w.starts_with(SAID)).cloned().collect();
    host.shutdown(Duration::from_secs(10));
    assert!(
        said.len() == 1 && said[0].contains("pretended-switch") && said[0].contains("measurement_build = true"),
        "the boot's weakened defaults do not name the measurement build it served: {said:?}"
    );
}
