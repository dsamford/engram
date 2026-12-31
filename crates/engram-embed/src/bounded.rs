//! Lists and tables out of a file, read no further than they may be long.
//!
//! What a file takes on disk says little of what it takes once read: a list of
//! empty words is three bytes a word there and forty in memory. So each is
//! counted as it is read, and one that goes on past its bound ends the reading.
//! A name that stands in a table twice does too: which of the two is meant,
//! nothing says.

use std::collections::BTreeMap;
use std::marker::PhantomData;

use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};

/// At most `N` of a kind, in their order.
pub(crate) struct Few<T, const N: usize>(pub(crate) Vec<T>);

/// At most `N` of a kind, each under a name of its own.
pub(crate) struct Table<V, const N: usize>(pub(crate) BTreeMap<String, V>);

impl<T, const N: usize> Default for Few<T, N> {
    fn default() -> Self {
        Few(Vec::new())
    }
}

impl<V, const N: usize> Default for Table<V, N> {
    fn default() -> Self {
        Table(BTreeMap::new())
    }
}

struct Reads<X>(PhantomData<X>);

impl<'de, T: Deserialize<'de>, const N: usize> Visitor<'de> for Reads<Few<T, N>> {
    type Value = Few<T, N>;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "a list of at most {N}")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
        let mut all = Vec::new();
        while let Some(x) = a.next_element()? {
            if all.len() == N {
                return Err(A::Error::custom(format_args!("a list goes on past the {N} that are taken")));
            }
            all.push(x);
        }
        Ok(Few(all))
    }
}

impl<'de, V: Deserialize<'de>, const N: usize> Visitor<'de> for Reads<Table<V, N>> {
    type Value = Table<V, N>;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "a table of at most {N}")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
        let mut all = BTreeMap::new();
        while let Some((name, x)) = a.next_entry::<String, V>()? {
            if all.len() == N {
                return Err(A::Error::custom(format_args!("a table goes on past the {N} that are taken")));
            }
            if all.insert(name, x).is_some() {
                return Err(A::Error::custom("a name stands in a table twice"));
            }
        }
        Ok(Table(all))
    }
}

impl<'de, T: Deserialize<'de>, const N: usize> Deserialize<'de> for Few<T, N> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_seq(Reads::<Self>(PhantomData))
    }
}

impl<'de, V: Deserialize<'de>, const N: usize> Deserialize<'de> for Table<V, N> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_map(Reads::<Self>(PhantomData))
    }
}
