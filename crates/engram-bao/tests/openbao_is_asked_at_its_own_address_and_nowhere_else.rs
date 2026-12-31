#![allow(clippy::disallowed_methods)] // A listener of the test's own, and the test run again.
//! OPENBAO IS ASKED AT THE ADDRESS THAT WAS NAMED AND NOWHERE ELSE: by no proxy
//! where that is this machine, by no redirect, and never at an address whose
//! host is not the one it seems to name. A listener stands where the token must
//! not go, and counts who comes.

#[path = "support/mock.rs"]
mod mock;

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::Duration;

use engram_bao::{BaoAuth, BaoClient, BaoError, BaoSettings};
use mock::MockBao;
use zeroize::Zeroizing;

/// Answers every request with `said`, and counts those who come.
struct Listener {
    address: String,
    came: Arc<AtomicUsize>,
}

impl Listener {
    fn saying(said: String) -> Listener {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("its address").to_string();
        let came = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&came);
        std::thread::spawn(move || {
            for mut socket in listener.incoming().flatten() {
                count.fetch_add(1, SeqCst);
                let mut lines = BufReader::new(socket.try_clone().expect("the socket")).lines();
                while lines.next().and_then(Result::ok).is_some_and(|l| !l.is_empty()) {}
                let _ = socket.write_all(said.as_bytes());
            }
        });
        Listener { address, came }
    }

    fn came(&self) -> usize {
        self.came.load(SeqCst)
    }
}

fn answer(status: &str, header: &str, body: &str) -> String {
    format!("HTTP/1.1 {status}\r\n{header}content-length: {}\r\nconnection: close\r\n\r\n{body}", body.len())
}

const A_TOKEN: &str = "{\"data\": {\"ttl\": 0, \"renewable\": false}}";

fn connect(address: &str) -> Result<Arc<BaoClient>, BaoError> {
    BaoClient::connect(BaoSettings {
        address: address.into(),
        namespace: None,
        ca_pem: None,
        auth: BaoAuth::Token(Zeroizing::new("root".into())),
        timeout: Duration::from_secs(5),
    })
}

#[test]
fn a_redirect_is_not_followed() {
    let other = Listener::saying(answer("200 OK", "", A_TOKEN));
    // THE CONTROL: it answers as an OpenBao does, and is counted.
    connect(&format!("http://{}", other.address)).expect("the other one, by its own address");
    assert_eq!(other.came(), 1);

    for status in ["301 Moved", "302 Found", "307 Temporary", "308 Permanent"] {
        let to = format!("location: http://{}/v1/auth/token/lookup-self\r\n", other.address);
        let asked = Listener::saying(answer(status, &to, ""));
        let e = connect(&format!("http://{}", asked.address)).err();
        assert_eq!(other.came(), 1, "{status}: another address was asked, and handed the token");
        let said = e.unwrap_or_else(|| panic!("{status}: taken for an answer"));
        assert!(matches!(&said, BaoError::Unreachable(why) if why.contains("none is followed")), "{status}: {said}");
        assert_eq!(asked.came(), 1, "{status}");
    }
}

#[test]
fn an_address_that_seems_to_name_this_machine_is_refused_and_not_asked() {
    let other = Listener::saying(answer("200 OK", "", A_TOKEN));
    for address in [
        format!("http://localhost:hunter2@{}", other.address),
        format!("http://[::1]@{}", other.address),
        format!("http://hunter2@{}", other.address),
        "http://localhost.example:8200".to_string(),
        "http://127.1:8200".to_string(),
    ] {
        let e = connect(&address).err().unwrap_or_else(|| panic!("{address} was taken"));
        assert!(matches!(e, BaoError::Misconfigured(_)), "{address}: {e}");
        assert!(!e.to_string().contains("hunter2"), "a password stood in a refusal: {e}");
    }
    assert_eq!(other.came(), 0, "an address that was refused was asked");
}

const AGAIN: &str = "RUN_AGAIN_BEHIND_A_PROXY";

#[test]
fn an_openbao_on_this_machine_is_asked_by_no_proxy() {
    if std::env::var_os(AGAIN).is_some() {
        let told = ureq::Agent::config_builder().build();
        assert!(told.proxy().is_some(), "THE CONTROL: the client takes no proxy from the environment");
        let bao = MockBao::start(Duration::from_secs(3600));
        connect(&bao.address()).expect("an OpenBao on this machine");
        return;
    }
    let proxy = Listener::saying(answer("502 Bad", "", ""));
    let ran = Command::new(std::env::current_exe().expect("this test's binary"))
        .args(["--exact", "an_openbao_on_this_machine_is_asked_by_no_proxy", "--nocapture"])
        .env(AGAIN, "1")
        .env("ALL_PROXY", format!("http://{}", proxy.address))
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .output()
        .expect("it runs again");
    assert_eq!(proxy.came(), 0, "OpenBao was asked by the proxy");
    let said = String::from_utf8_lossy(&ran.stdout).into_owned() + &String::from_utf8_lossy(&ran.stderr);
    assert!(ran.status.success() && said.contains("1 passed"), "{said}");
}
