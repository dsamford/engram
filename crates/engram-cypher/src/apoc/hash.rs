//! `apoc.util.sha256(values)`: the SHA-256 of the texts of a list's values, one after another, in hexadecimal.
//!
//! What it hashes is APOC 5.26's text of each value: a null is none, a list is `[a, b]` and a map `{k=v, l=w}` by its
//! names in order. Each piece goes to the digest as it is met, and nothing is built but the answer. A node, a
//! relationship, a path, a point and a vector have a text in Java that no page of APOC's names: they are refused.

use ring::digest::{Context, SHA256};

use super::{go_on, list, refused};
use crate::eval::EvalError;
use crate::value::Value;

struct Texts<'n> {
    name: &'n str,
    digest: Context,
    seen: usize,
}

impl Texts<'_> {
    fn add(&mut self, v: &Value) -> Result<(), EvalError> {
        self.seen += 1;
        go_on(self.seen)?;
        match v {
            Value::Null => {}
            Value::Str(s) => self.digest.update(s.as_bytes()),
            Value::Int(i) => self.digest.update(i.to_string().as_bytes()),
            Value::Float(f) => self.digest.update(crate::float_text(*f).as_bytes()),
            Value::Bool(b) => self.digest.update(b.to_string().as_bytes()),
            Value::Date(_)
            | Value::Time { .. }
            | Value::LocalTime(_)
            | Value::DateTime { .. }
            | Value::LocalDateTime { .. }
            | Value::Duration { .. } => self.digest.update(crate::temporal_text(v).as_bytes()),
            Value::List(items) => {
                self.digest.update(b"[");
                for (i, v) in items.iter().enumerate() {
                    if i > 0 {
                        self.digest.update(b", ");
                    }
                    self.add(v)?;
                }
                self.digest.update(b"]");
            }
            Value::Map(m) => {
                self.digest.update(b"{");
                for (i, (k, v)) in m.iter().enumerate() {
                    if i > 0 {
                        self.digest.update(b", ");
                    }
                    self.digest.update(k.as_bytes());
                    self.digest.update(b"=");
                    self.add(v)?;
                }
                self.digest.update(b"}");
            }
            other => return Err(refused(self.name, format!("has no text to hash for {}", other.type_name()))),
        }
        Ok(())
    }
}

pub(super) fn sha256(name: &str, values: &Value) -> Result<Value, EvalError> {
    // APOC fails on a null list; so does this.
    let values = list(name, values)?.ok_or_else(|| refused(name, "takes a list, got null"))?;
    let mut texts = Texts { name, digest: Context::new(&SHA256), seen: 0 };
    values.iter().try_for_each(|v| texts.add(v))?;
    let mut out = String::with_capacity(64);
    for byte in texts.digest.finish().as_ref() {
        for half in [byte >> 4, byte & 15] {
            out.push(char::from_digit(u32::from(half), 16).expect("half a byte is a digit"));
        }
    }
    Ok(Value::Str(out))
}
