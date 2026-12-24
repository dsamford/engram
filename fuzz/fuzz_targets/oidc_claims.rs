//! Our mapping of a verified token's claims to a principal: the one part of
//! single sign-on that is ours rather than the JWT library's. Whatever the
//! claims, a role is taken only where the token's own organisation granted it,
//! in a project the issuer is configured with that the token names in `aud`,
//! and the attributes stay within their caps.
#![no_main]

use engram_oidc::claims::{MAX_ATTR_NAME, MAX_ATTR_VALUE, MAX_ATTRS, map, project_roles_claim};
use engram_oidc::{ClaimNames, StepUp};
use libfuzzer_sys::fuzz_target;

/// The issuer's configured audience: the project its seeds name.
const AUDIENCES: [&str; 1] = ["312345678901234567"];

fuzz_target!(|data: &[u8]| {
    let Ok(claims) = serde_json::from_slice::<serde_json::Value>(data) else {
        return;
    };
    let names = ClaimNames::default();
    let audiences: Vec<String> = AUDIENCES.iter().map(|a| a.to_string()).collect();
    let Some(m) = map(&claims, &names, &StepUp::zitadel(), &audiences) else {
        return;
    };
    if !m.roles.is_empty() {
        let org = m.org.as_deref().expect("a role taken with no organisation");
        let named = |a: &str| match &claims["aud"] {
            serde_json::Value::String(x) => x == a,
            serde_json::Value::Array(xs) => xs.iter().any(|x| x.as_str() == Some(a)),
            _ => false,
        };
        for role in &m.roles {
            assert!(
                audiences.iter().any(|a| named(a.as_str())
                    && claims[project_roles_claim(a).as_str()][role.as_str()]
                        .as_object()
                        .is_some_and(|o| o.contains_key(org))),
                "{role} was taken though {org} did not grant it in a project the token names and the issuer serves"
            );
        }
    }
    assert!(m.attrs.len() <= MAX_ATTRS, "{} attributes taken", m.attrs.len());
    for (k, vs) in &m.attrs {
        assert!(k.len() <= MAX_ATTR_NAME, "an attribute name of {} bytes", k.len());
        for v in vs {
            assert!(v.len() <= MAX_ATTR_VALUE, "an attribute value of {} bytes", v.len());
        }
    }
});
