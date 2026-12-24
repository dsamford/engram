//! A configuration file the server refuses is named, with the line and the
//! key at fault — or, for a refusal made once the file has parsed, the
//! setting and the entry's place — and never with a value from it.
//!
//! The refusal goes to stderr, which wherever a platform collects it is a
//! log that others read. The TOML parser's own account of an error quotes
//! the offending line whole, and serde's quotes the value it could not take,
//! so a misspelt key (`passwrod = "hunter2"`), a value of the wrong type, an
//! unquoted secret or a duplicated key put the secret in that log. A
//! secret is meant to be a reference (`file:`, `env:`, `bao:`) — the file
//! refuses a literal in a secret's place — but the refusal of a key the
//! file does not know cannot tell a secret from anything else, so it
//! echoes nothing.

use engram_server::config::SecurityConfig;

const SECRET: &str = "hunter2-correct-horse";

fn refused(text: &str) -> String {
    match SecurityConfig::parse(text) {
        Ok(_) => panic!("the file was accepted:\n{text}"),
        Err(e) => e.to_string(),
    }
}

fn holds_no_value(what: &str, text: &str, names: &[&str]) {
    let said = refused(text);
    assert!(!said.contains(SECRET), "{what}: the refusal echoed a value from the file: {said}");
    assert!(!said.contains("hunter2"), "{what}: the refusal echoed part of a value: {said}");
    for n in names {
        assert!(said.contains(n), "{what}: the refusal does not name `{n}`: {said}");
    }
}

#[test]
fn a_misspelt_key_is_named_without_its_value() {
    holds_no_value(
        "an unknown key",
        &format!("[auth]\nmode = \"off\"\npasswrod = \"{SECRET}\"\n"),
        &["passwrod", "line 3"],
    );
}

#[test]
fn a_value_of_the_wrong_type_is_named_without_the_value() {
    holds_no_value(
        "a string where a number goes",
        &format!("[limits]\nstatements_per_second = \"{SECRET}\"\n"),
        &["statements_per_second", "line 2"],
    );
    holds_no_value(
        "a string that is no setting's word",
        &format!("[auth]\nmode = \"{SECRET}\"\n"),
        &["mode", "line 2"],
    );
}

#[test]
fn a_syntax_error_is_placed_without_the_line() {
    holds_no_value("an unquoted value", &format!("[auth]\nmode = {SECRET}\n"), &["line 2"]);
    holds_no_value(
        "a key given twice",
        &format!("[auth]\nmode = \"off\"\nmode = \"{SECRET}\"\n"),
        &["line 3"],
    );
    holds_no_value(
        "an unterminated string",
        &format!("[auth]\nmode = \"{SECRET}\n"),
        &["line 2"],
    );
}

/// The validator's own refusals, made once the file has parsed, keep the same
/// rule: each names the setting, the entry by its place among its table's
/// entries, and the words the setting takes, and quotes nothing from the file.
/// A secret pasted into the wrong field — an OpenBao method, an issuer, a
/// grant's role — would otherwise come back whole.
#[test]
fn a_value_the_validator_refuses_is_named_without_the_value() {
    const BAO: &str = "[bao]\naddress = \"http://127.0.0.1:8200\"\n[bao.auth]\nmethod = \"token\"\n\
                       token = \"env:ENGRAM_BAO_TOKEN\"\n";
    holds_no_value(
        "an OpenBao login method",
        &format!("[bao]\naddress = \"http://127.0.0.1:8200\"\n[bao.auth]\nmethod = \"{SECRET}\"\n"),
        &["bao.auth.method", "token, approle, kubernetes"],
    );
    holds_no_value(
        "an OpenBao address",
        &format!("[bao]\naddress = \"{SECRET}\"\n[bao.auth]\nmethod = \"token\"\ntoken = \"env:ENGRAM_BAO_TOKEN\"\n"),
        &["bao.address", "http"],
    );

    let issuer = |fields: String| format!("[[oidc.issuer]]\n{fields}\n");
    holds_no_value(
        "an issuer at no web address",
        &issuer(format!("issuer = \"{SECRET}\"\naudiences = [\"engram\"]")),
        &["oidc.issuer #1", "issuer", "https"],
    );
    holds_no_value(
        "a key set at no web address",
        &issuer(format!("issuer = \"https://idp.example\"\naudiences = [\"engram\"]\njwks_uri = \"{SECRET}\"")),
        &["oidc.issuer #1", "jwks_uri", "https"],
    );
    holds_no_value(
        "an introspection endpoint at no web address",
        &issuer(format!(
            "issuer = \"https://idp.example\"\naudiences = [\"engram\"]\nintrospection = {{ endpoint = \"{SECRET}\", \
             client_id = \"engram\", client_secret = \"env:ENGRAM_OIDC_SECRET\" }}"
        )),
        &["oidc.issuer #1", "introspection.endpoint", "https"],
    );
    holds_no_value(
        "an issuer with no audience",
        &issuer(format!("issuer = \"https://{SECRET}.example\"\naudiences = []")),
        &["oidc.issuer #1", "audience"],
    );
    holds_no_value(
        "an algorithm no identity provider signs with",
        &issuer(format!("issuer = \"https://idp.example\"\naudiences = [\"engram\"]\nalgorithms = [\"{SECRET}\"]")),
        &["oidc.issuer #1", "algorithms", "RS256"],
    );

    holds_no_value(
        "a key digest that is not hex",
        &format!("[[auth.certificate]]\nsubject = \"svc\"\nspki_sha256 = \"{SECRET}\"\n"),
        &["auth.certificate #1", "spki_sha256", "64 hex digits"],
    );
    holds_no_value(
        "a certificate binding that matches nothing",
        &format!("[[auth.certificate]]\nsubject = \"{SECRET}\"\n"),
        &["auth.certificate #1", "spiffe, subject_dn, spki_sha256"],
    );

    // The second grant is the bad one, so the refusal must say which.
    let grant = |fields: String| {
        format!(
            "[[auth.role]]\nname = \"analyst\"\nrealm = 1\n\n[[auth.grant]]\nrole = \"analyst\"\naction = \"read\"\n\
             resource = \"namespace:1/1\"\n\n[[auth.grant]]\nrole = \"analyst\"\n{fields}\n"
        )
    };
    holds_no_value(
        "a grant's effect",
        &grant(format!("effect = \"{SECRET}\"\naction = \"read\"\nresource = \"namespace:1/1\"")),
        &["auth.grant #2", "effect", "allow", "deny"],
    );
    holds_no_value(
        "a grant's action",
        &grant(format!("action = \"{SECRET}\"\nresource = \"namespace:1/1\"")),
        &["auth.grant #2", "action", "read, write"],
    );
    // The last names a procedure the server does not have. It is a DENY: an
    // EXECUTE allowed on a procedure is refused as unenforced before the
    // procedure is looked up.
    for (effect, action, resource) in [
        ("allow", "read", SECRET.to_string()),
        ("allow", "read", format!("realm:{SECRET}")),
        ("allow", "read", format!("namespace:1/{SECRET}")),
        ("allow", "read", format!("label:1/1/{SECRET}/more")),
        ("deny", "execute", format!("procedure:{SECRET}")),
    ] {
        holds_no_value(
            &format!("a grant's resource {resource:?}"),
            &grant(format!("effect = \"{effect}\"\naction = \"{action}\"\nresource = \"{resource}\"")),
            &["auth.grant #2", "resource"],
        );
    }
    holds_no_value(
        "a grant to a role that is not declared",
        &format!("[[auth.grant]]\nrole = \"{SECRET}\"\naction = \"read\"\nresource = \"namespace:1/1\"\n"),
        &["auth.grant #1", "role", "auth.role"],
    );
    holds_no_value(
        "a binding to a role that is not declared",
        &format!("[[auth.bind]]\nissuer = \"local\"\nsubject = \"alice\"\nrole = \"{SECRET}\"\n"),
        &["auth.bind #1", "role"],
    );
    holds_no_value(
        "a role declared twice",
        &format!("[[auth.role]]\nname = \"{SECRET}\"\n\n[[auth.role]]\nname = \"{SECRET}\"\n"),
        &["auth.role #2", "declared"],
    );

    holds_no_value(
        "a customer-held key's name given twice",
        &format!(
            "{BAO}\n[keys]\nkeystore = \"/var/lib/engram/keys\"\nunlock_env = \"ENGRAM_UNLOCK\"\n\n\
             [[keys.tenant]]\nname = \"{SECRET}\"\nkey = \"k1\"\nrealm = 1\n\n\
             [[keys.tenant]]\nname = \"{SECRET}\"\nkey = \"k2\"\nrealm = 2\n"
        ),
        &["keys.tenant #2", "#1", "name"],
    );
}

#[test]
fn a_file_read_from_disk_is_refused_the_same_way() {
    let path = std::env::temp_dir().join(format!("engram-config-echo-{}.toml", std::process::id()));
    std::fs::write(&path, format!("[auth]\npasswrod = \"{SECRET}\"\n")).expect("write");
    let said = SecurityConfig::load(&path).expect_err("accepted").to_string();
    let _ = std::fs::remove_file(&path);
    assert!(!said.contains("hunter2"), "{said}");
    assert!(said.contains("passwrod") && said.contains(&path.display().to_string()), "{said}");
}
