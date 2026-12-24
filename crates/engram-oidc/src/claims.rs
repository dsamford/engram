//! What a verified token's claims become: an organisation, the roles granted
//! IN that organisation, attributes, and whether the login stepped up.
//! Pure — the tests drive it with claim sets the identity provider could send.
//!
//! **The server decides the realm.** A token names its organisation — Zitadel's
//! `urn:zitadel:iam:user:resourceowner:id` — and the realm is whatever
//! `BIND ORG` bound that organisation to. The claim is never parsed as a realm
//! number: a token that could name its own realm would be the self-asserted
//! coordinate this milestone exists to remove.
//!
//! **Roles are taken only where they were granted.** Zitadel's roles claim maps
//! each role key to the organisations that granted it —
//! `{"admin": {"<org id>": "<org domain>"}}` — so one token can carry a role
//! granted in a DIFFERENT organisation. Taking the keys blindly would let an
//! administrator of one tenant act as one in another; only role keys whose
//! grants include the token's own organisation are taken.
//!
//! **Roles are taken only from the projects the server serves.** Zitadel puts
//! a project's roles under the project's own claim,
//! `urn:zitadel:iam:org:project:<project id>:roles`
//! ([`project_roles_claim`]). Its generic claim,
//! `urn:zitadel:iam:org:project:roles`, holds the roles of the project of the
//! client that asked for the token, and a client of any project can put this
//! server's project in a token's `aud`: read by default, it let another
//! project's `tenant_admin` act as one here. So by default the roles read are
//! those under the claim of each project the issuer is configured with as an
//! audience that the token names in `aud`, and [`ClaimNames::roles`] names
//! one claim to read instead.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use serde_json::Value;

/// Metadata entries taken as attributes, at most. Every grant condition naming
/// an attribute reads this set, so a token must not be able to make it large.
pub const MAX_ATTRS: usize = 32;
/// An attribute's name, at most, in bytes.
pub const MAX_ATTR_NAME: usize = 64;
/// An attribute's value, at most, in bytes, once decoded: the principal's own
/// bound, so every attribute taken fits it whole. A principal handed one past
/// its bounds refuses the LOGON (decision D16); a value the mapper does not
/// take is absent instead, which a grant's condition reads as Unknown — an
/// allow does not apply, a deny does.
pub const MAX_ATTR_VALUE: usize = engram_authz::identity::MAX_ATTR_BYTES;

/// Which claims carry what. The defaults are Zitadel's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimNames {
    /// The organisation the subject belongs to.
    pub org: String,
    /// The claim carrying the project roles, keyed by role, each mapping
    /// granting organisations. `None`, the default: the project's own claim
    /// ([`project_roles_claim`]) of each audience the issuer is configured
    /// with that the token names in `aud`.
    pub roles: Option<String>,
    /// Metadata, base64 values, taken as attributes. `None` takes none.
    pub metadata: Option<String>,
}

impl Default for ClaimNames {
    fn default() -> Self {
        ClaimNames {
            org: "urn:zitadel:iam:user:resourceowner:id".into(),
            roles: None,
            metadata: Some("urn:zitadel:iam:user:metadata".into()),
        }
    }
}

/// What counts as a step-up.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StepUp {
    /// Any of these in `amr` is strong: a second factor, a hardware key.
    pub amr: BTreeSet<String>,
    /// This `acr` is strong.
    pub acr: BTreeSet<String>,
}

impl StepUp {
    /// The methods Zitadel reports for a second factor or a passkey.
    pub fn zitadel() -> StepUp {
        StepUp {
            amr: ["mfa", "otp", "u2f", "user", "hwk"].into_iter().map(String::from).collect(),
            acr: BTreeSet::new(),
        }
    }
}

/// A token's claims, mapped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapped {
    /// The subject.
    pub subject: String,
    /// The organisation, if the token names one.
    pub org: Option<String>,
    /// Role keys granted in that organisation.
    pub roles: BTreeSet<String>,
    /// Attributes from metadata.
    pub attrs: BTreeMap<String, BTreeSet<String>>,
    /// How many metadata entries were not taken as attributes — past
    /// [`MAX_ATTRS`], a name or value past its bound, or a value that is not
    /// base64 text — so the logon's record can say so. A count only: which
    /// entries, and what they held, are nobody's to keep.
    pub metadata_not_taken: u32,
    /// Whether the login stepped up.
    pub strong: bool,
    /// When the token was issued, in milliseconds.
    pub issued_at_ms: Option<u64>,
    /// When it expires, in milliseconds.
    pub expires_at_ms: Option<u64>,
}

/// The longest subject, or issuer, a token's principal may carry, in bytes:
/// the longest string the security catalogue keeps
/// ([`engram_authz::catalogue::MAX_ROW_STRING`]). A subject is erased by
/// `ERASE SUBJECT`, whose request the catalogue keeps until it is approved,
/// so one longer could log on and never be erased. OpenID Connect Core caps
/// `sub` at 255 ASCII characters, far inside it.
pub const MAX_IDENTITY_BYTES: usize = engram_authz::catalogue::MAX_ROW_STRING;

// [`Unmapped::why`] names the bound in its words.
const _: () = assert!(MAX_IDENTITY_BYTES == 4096);

/// Why a verified token's claims were not taken ([`take`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unmapped {
    /// The claims name no subject.
    NoSubject,
    /// The subject is longer than [`MAX_IDENTITY_BYTES`].
    SubjectTooLong,
}

impl Unmapped {
    /// What the holder of the token is told: the token verified, so naming
    /// what of it was refused tells its holder nothing the token does not.
    pub fn why(self) -> &'static str {
        match self {
            Unmapped::NoSubject => "the token names no subject",
            Unmapped::SubjectTooLong => {
                "the token's subject is longer than this server keeps (4096 bytes): it could never be erased"
            }
        }
    }
}

/// The claim Zitadel carries `project`'s roles in: the roles granted in the
/// project with the id `project`, keyed by role, each mapping the
/// organisations that granted it. A token carries it for each project in its
/// audience when the roles of those projects are asked for
/// (`urn:zitadel:iam:org:projects:roles`).
pub fn project_roles_claim(project: &str) -> String {
    format!("urn:zitadel:iam:org:project:{project}:roles")
}

/// Whether `audience` is among those the token names in `aud`: one string, or
/// a list of them.
fn names_audience(claims: &Value, audience: &str) -> bool {
    match &claims["aud"] {
        Value::String(a) => a == audience,
        Value::Array(a) => a.iter().any(|x| x.as_str() == Some(audience)),
        _ => false,
    }
}

/// Map a verified token's claims, or `None` where [`take`] refuses them.
pub fn map(claims: &Value, names: &ClaimNames, step_up: &StepUp, audiences: &[String]) -> Option<Mapped> {
    take(claims, names, step_up, audiences).ok()
}

/// Map a verified token's claims, or say why they cannot be taken: a
/// subject that is not there, or one longer than [`MAX_IDENTITY_BYTES`].
/// `audiences` are the issuer's configured audiences: unless `names` names
/// one roles claim, the roles are read from the own claim of each of them
/// that the token names in `aud` ([`project_roles_claim`]).
pub fn take(claims: &Value, names: &ClaimNames, step_up: &StepUp, audiences: &[String]) -> Result<Mapped, Unmapped> {
    let subject = claims["sub"].as_str().ok_or(Unmapped::NoSubject)?.to_string();
    if subject.len() > MAX_IDENTITY_BYTES {
        engram_observe::counted!("oidc.tokens refused for a subject longer than the catalogue keeps");
        return Err(Unmapped::SubjectTooLong);
    }
    let org = claims[names.org.as_str()].as_str().map(str::to_string);
    let mut roles = BTreeSet::new();
    if let Some(org_id) = org.as_deref() {
        // The one claim named, or the own claim of each project this issuer
        // serves that the token was minted for: never the generic claim, the
        // requesting client's project's, unless it is the one named.
        let read: Vec<String> = match names.roles.as_deref() {
            Some(claim) => vec![claim.to_string()],
            None => audiences
                .iter()
                .filter(|a| names_audience(claims, a))
                .map(|a| project_roles_claim(a))
                .collect(),
        };
        for granted in read.iter().filter_map(|c| claims[c.as_str()].as_object()) {
            for (role, orgs) in granted {
                if orgs.as_object().is_some_and(|o| o.contains_key(org_id)) {
                    roles.insert(role.clone());
                } else {
                    engram_observe::sometimes!("oidc.a role granted in another organisation was not taken", true);
                }
            }
        }
    }
    let mut attrs = BTreeMap::new();
    let mut metadata_not_taken = 0u32;
    if let Some(m) = names.metadata.as_deref().and_then(|n| claims[n].as_object()) {
        for (k, v) in m {
            let value = v
                .as_str()
                .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b).ok())
                .and_then(|b| String::from_utf8(b).ok());
            match value {
                Some(value) if attrs.len() < MAX_ATTRS && k.len() <= MAX_ATTR_NAME && value.len() <= MAX_ATTR_VALUE => {
                    attrs.insert(k.clone(), [value].into_iter().collect());
                }
                _ => {
                    engram_observe::counted!("oidc.metadata entries not taken");
                    metadata_not_taken = metadata_not_taken.saturating_add(1);
                }
            }
        }
    }
    let amr: BTreeSet<&str> = claims["amr"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let strong = amr.iter().any(|m| step_up.amr.contains(*m))
        || claims["acr"].as_str().is_some_and(|a| step_up.acr.contains(a));
    Ok(Mapped {
        subject,
        org,
        roles,
        attrs,
        metadata_not_taken,
        strong,
        issued_at_ms: claims["iat"].as_u64().map(|s| s.saturating_mul(1000)),
        expires_at_ms: claims["exp"].as_u64().map(|s| s.saturating_mul(1000)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The audience the tests' issuer is configured with: its project.
    fn project() -> Vec<String> {
        vec!["p1".to_string()]
    }

    #[test]
    fn only_roles_granted_in_the_tokens_own_organisation_are_taken() {
        let c = json!({
            "sub": "u1",
            "aud": ["p1"],
            "urn:zitadel:iam:user:resourceowner:id": "org-a",
            "urn:zitadel:iam:org:project:p1:roles": {
                "reader": { "org-a": "a.example" },
                "tenant_admin": { "org-b": "b.example" },
                "both": { "org-a": "a.example", "org-b": "b.example" }
            },
            "amr": ["pwd"],
        });
        let m = map(&c, &ClaimNames::default(), &StepUp::zitadel(), &project()).expect("maps");
        assert_eq!(m.org.as_deref(), Some("org-a"));
        assert_eq!(
            m.roles,
            ["both", "reader"].into_iter().map(String::from).collect::<BTreeSet<_>>(),
            "a role granted only in org-b is not org-a's"
        );
        assert!(!m.strong, "a password alone is not a step-up");
    }

    #[test]
    fn a_second_factor_is_a_step_up_and_metadata_are_attributes() {
        let c = json!({
            "sub": "u1",
            "amr": ["pwd", "mfa", "otp"],
            "iat": 1_700_000_000u64,
            "exp": 1_700_003_600u64,
            "urn:zitadel:iam:user:metadata": { "department": "ZmluYW5jZQ==" },
        });
        let m = map(&c, &ClaimNames::default(), &StepUp::zitadel(), &project()).expect("maps");
        assert!(m.strong);
        assert!(m.org.is_none() && m.roles.is_empty(), "no organisation: no roles");
        assert_eq!(m.attrs["department"], ["finance".to_string()].into_iter().collect());
        assert_eq!(m.issued_at_ms, Some(1_700_000_000_000));
        assert_eq!(m.expires_at_ms, Some(1_700_003_600_000));
        let acr = StepUp {
            amr: BTreeSet::new(),
            acr: ["urn:engram:strong".to_string()].into_iter().collect(),
        };
        assert!(map(&json!({"sub": "u", "acr": "urn:engram:strong"}), &ClaimNames::default(), &acr, &project())
            .expect("maps")
            .strong);
        assert!(map(&json!({"iss": "no subject"}), &ClaimNames::default(), &acr, &project()).is_none());
    }

    #[test]
    fn metadata_beyond_the_cap_is_not_taken() {
        let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
        let mut meta = serde_json::Map::new();
        // Sorted first, so each is judged before the count runs out.
        meta.insert("a".repeat(MAX_ATTR_NAME + 1), json!(b64("v")));
        meta.insert("aa_long".into(), json!(b64(&"x".repeat(MAX_ATTR_VALUE + 1))));
        meta.insert("aa_not_base64".into(), json!("%%%"));
        for i in 0..MAX_ATTRS + 8 {
            meta.insert(format!("m{i:02}"), json!(b64("v")));
        }
        let m = map(
            &json!({ "sub": "u", "urn:zitadel:iam:user:metadata": meta }),
            &ClaimNames::default(),
            &StepUp::zitadel(),
            &project(),
        )
        .expect("maps");
        assert_eq!(m.attrs.len(), MAX_ATTRS, "no more than the cap");
        assert!(m.attrs.keys().all(|k| k.starts_with('m')), "an oversized name or value is not taken");
        assert!(m.attrs.contains_key("m00") && !m.attrs.contains_key(&format!("m{MAX_ATTRS:02}")));
        // The three it could not take, and the eight past the cap, counted.
        assert_eq!(m.metadata_not_taken, 3 + 8, "the entries not taken are not counted");
        let whole =
            map(&json!({ "sub": "u" }), &ClaimNames::default(), &StepUp::zitadel(), &project()).expect("maps");
        assert_eq!(whole.metadata_not_taken, 0, "a token with no metadata lost some");
    }
}
