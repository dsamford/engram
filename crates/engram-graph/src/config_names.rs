//! Which properties a call's configuration names.
//!
//! An algorithm's `relationshipWeightProperty`, a rerank's `property`: the
//! statement spells no property there, and the call reads one. Whoever holds a
//! call to what its session may read asks here, and asks nothing of its own:
//! the check of a statement before it runs and the look for whether it touches
//! an encrypted property at all (`columns`), and the hold of the call as it runs
//! (`access::hold_call`).
//!
//! A string names a property. A list names what its items name, and a map what
//! its keys name and what its values name, at any depth: `{age: 'DEFAULT'}`
//! names `age`, and so does `{years: {property: 'age'}}`. `DEFAULT`, `years` and
//! `property` count as names there too, which matters only to a session that may
//! not read a property called that. A null names nothing, and a number or a
//! boolean inside a map is a setting of the property its key names.
//!
//! Anything else is UNREAD, and what is unread may name every property: a call
//! handed it is refused wherever there is one its session may not read.

use std::collections::BTreeSet;

use engram_cypher::Value;
use engram_cypher::ast::Expr;
use engram_proc::{ProcType, ProcedureSignature, PropertyReads};

/// What the value under one configuration key names.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Named {
    /// The properties.
    pub(crate) names: BTreeSet<String>,
    /// Whether some part of it is no name, no list and no map of them, or is
    /// one the statement computes as it runs: it may name any property.
    pub(crate) unread: bool,
}

impl Named {
    /// What `value` names.
    pub(crate) fn of(value: &Value) -> Named {
        let mut named = Named::default();
        named.value(value, false);
        named
    }

    /// `setting`: inside a map, where a number or a boolean is a setting.
    fn value(&mut self, value: &Value, setting: bool) {
        match value {
            Value::Null => {}
            Value::Str(p) => {
                self.names.insert(p.clone());
            }
            Value::List(items) => {
                for item in items.iter() {
                    self.value(item, setting);
                }
            }
            Value::Map(entries) => {
                for (k, v) in entries {
                    self.names.insert(k.clone());
                    self.value(v, true);
                }
            }
            Value::Bool(_) | Value::Int(_) | Value::Float(_) if setting => {}
            _ => self.unread = true,
        }
    }

    /// The same of an expression, a parameter's value from `param`.
    fn expr(&mut self, e: &Expr, setting: bool, param: &dyn Fn(&str) -> Option<Value>) {
        match e {
            Expr::Null => {}
            Expr::Str(p) => {
                self.names.insert(p.clone());
            }
            Expr::List(items) => {
                for item in items {
                    self.expr(item, setting, param);
                }
            }
            Expr::Map(entries) => {
                for (k, v) in entries {
                    self.names.insert(k.clone());
                    self.expr(v, true, param);
                }
            }
            Expr::Param(p) => match param(p) {
                Some(v) => self.value(&v, setting),
                None => self.unread = true,
            },
            Expr::Bool(_) | Expr::Int(_) | Expr::Float(_) if setting => {}
            _ => self.unread = true,
        }
    }
}

/// What a call's configuration names, read off the statement.
#[derive(Debug, Default)]
pub(crate) struct Configured {
    /// Each key that names a property and what stands under it, as written.
    pub(crate) keys: Vec<(String, Named)>,
    /// Whether the statement computes the configuration itself as it runs, so
    /// that even its keys are not known.
    pub(crate) unread: bool,
}

/// What the configuration of a call of `sig` with `args` names, under the keys
/// its catalogue entry declares ([`PropertyReads::ConfigKeys`]); nothing for an
/// entry that declares none. `param` is a parameter's value, `None` for one that
/// is not known yet.
pub(crate) fn of_call(sig: &ProcedureSignature, args: &[Expr], param: &dyn Fn(&str) -> Option<Value>) -> Configured {
    let mut found = Configured::default();
    let PropertyReads::ConfigKeys(keys) = sig.properties else {
        return found;
    };
    let names_one = |k: &str| keys.contains(&k);
    for (arg, declared) in args.iter().zip(sig.args) {
        if declared.ty != ProcType::Map {
            continue;
        }
        match arg {
            Expr::Null => {}
            Expr::Map(entries) => {
                for (k, v) in entries.iter().filter(|(k, _)| names_one(k)) {
                    let mut named = Named::default();
                    named.expr(v, false, param);
                    found.keys.push((k.clone(), named));
                }
            }
            Expr::Param(p) => match param(p) {
                Some(Value::Map(entries)) => {
                    for (k, v) in entries.iter().filter(|(k, _)| names_one(k)) {
                        found.keys.push((k.clone(), Named::of(v)));
                    }
                }
                // No map is no configuration, and the call says so itself.
                Some(_) => {}
                None => found.unread = true,
            },
            _ => found.unread = true,
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::{Named, of_call};
    use engram_cypher::Value;
    use engram_cypher::ast::Expr;

    fn text(s: &str) -> Value {
        Value::Str(s.into())
    }

    fn list(items: &[Value]) -> Value {
        Value::List(items.to_vec().into())
    }

    fn map(entries: &[(&str, Value)]) -> Value {
        Value::Map(entries.iter().map(|(k, v)| (k.to_string(), v.clone())).collect())
    }

    /// The literal that spells `v`.
    fn spelled(v: &Value) -> Expr {
        match v {
            Value::Null => Expr::Null,
            Value::Bool(b) => Expr::Bool(*b),
            Value::Int(i) => Expr::Int(*i),
            Value::Float(f) => Expr::Float(*f),
            Value::Str(s) => Expr::Str(s.clone()),
            Value::List(items) => Expr::List(items.iter().map(spelled).collect()),
            Value::Map(entries) => Expr::Map(entries.iter().map(|(k, v)| (k.clone(), spelled(v))).collect()),
            other => panic!("no literal in this test: {other:?}"),
        }
    }

    /// Every form names the same as a literal, as a parameter under the key, and
    /// in a configuration that is a parameter as a whole.
    #[test]
    fn a_name_is_read_alike_however_it_is_handed() {
        let cases = [
            (text("fee"), vec!["fee"], false),
            (list(&[text("w"), text("fee")]), vec!["fee", "w"], false),
            (map(&[("fee", text("DEFAULT"))]), vec!["DEFAULT", "fee"], false),
            (map(&[("fee", Value::Float(0.5)), ("w", Value::Bool(true))]), vec!["fee", "w"], false),
            (map(&[("x", map(&[("property", text("fee"))]))]), vec!["fee", "property", "x"], false),
            (list(&[map(&[("fee", Value::Null)])]), vec!["fee"], false),
            (Value::Null, vec![], false),
            (list(&[]), vec![], false),
            (Value::Int(5), vec![], true),
            (Value::Bool(true), vec![], true),
            (list(&[text("w"), Value::Float(1.5)]), vec!["w"], true),
        ];
        let sig = engram_proc::lookup("engram.algo.pagerank.stream").expect("in the catalogue");
        let key = "relationshipWeightProperty";
        for (value, names, unread) in cases {
            let want = Named { names: names.iter().map(|n| n.to_string()).collect(), unread };
            assert_eq!(Named::of(&value), want, "{value:?}");
            let whole = map(&[(key, value.clone())]);
            let param = |p: &str| match p {
                "value" => Some(value.clone()),
                "whole" => Some(whole.clone()),
                _ => None,
            };
            for arg in [
                Expr::Map(vec![(key.to_string(), spelled(&value))]),
                Expr::Map(vec![(key.to_string(), Expr::Param("value".into()))]),
                Expr::Param("whole".into()),
            ] {
                let found = of_call(sig, std::slice::from_ref(&arg), &param);
                assert!(!found.unread, "{arg:?}");
                assert_eq!(found.keys, vec![(key.to_string(), Named { names: want.names.clone(), unread })], "{arg:?}");
            }
        }
    }

    /// What the statement computes, and a parameter nobody has given, is unread;
    /// a key that names no property is not looked at.
    #[test]
    fn what_is_computed_as_the_statement_runs_is_unread() {
        let sig = engram_proc::lookup("engram.algo.pagerank.stream").expect("in the catalogue");
        let none = |_: &str| None::<Value>;
        for arg in [Expr::Var("c".into()), Expr::Param("c".into())] {
            assert!(of_call(sig, std::slice::from_ref(&arg), &none).unread, "{arg:?}");
            let under = |key: &str| Expr::Map(vec![(key.to_string(), arg.clone())]);
            let found = of_call(sig, &[under("relationshipWeightProperty")], &none);
            assert!(found.keys.len() == 1 && found.keys[0].1.unread, "{arg:?}: {found:?}");
            let other = of_call(sig, &[under("sourceNode")], &none);
            assert!(other.keys.is_empty() && !other.unread, "{arg:?}: {other:?}");
        }
    }
}
