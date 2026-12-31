//! The element ids of a graph's own nodes and relationships.
//!
//! Ids are counted in each graph, so node 12 of one and node 12 of another
//! are two nodes. A namespace's own graph writes `n:12` and `r:12`. A database
//! beside it is reached by clients that reach the namespace's own graph too,
//! by one driver and under one bookmark, and an id kept from the one and asked
//! of the other would find another node. So such a graph names itself in its
//! ids, `n:<number>:12`, the form an entity read from another namespace has,
//! and finds nothing by any other.
//!
//! Files an export writes keep the plain form: an id in a file is the file's
//! own.

use crate::Graph;

impl Graph {
    /// Have this graph's element ids name it by its namespace's number: set
    /// where the graph of a database that is no namespace's own is made, and
    /// before it serves anything.
    pub fn set_ids_name_the_graph(&self, on: bool) {
        self.ids_name_the_graph.set(on);
    }

    /// The number this graph's element ids name; `None` for one whose ids are
    /// plain.
    pub fn ids_number(&self) -> Option<u32> {
        self.ids_name_the_graph.get().then(|| self.namespace().0)
    }

    /// The element id of this graph's own entity `id`: `kind` is `n` for a
    /// node, `r` for a relationship. A node's imported identity is not asked
    /// after here (`Graph::node_element_id`).
    pub fn own_element_id(&self, kind: char, id: u64) -> String {
        match self.ids_number() {
            None => format!("{kind}:{id}"),
            Some(number) => format!("{kind}:{number}:{id}"),
        }
    }

    /// The id of this graph's own entity that `text` names, by the form
    /// [`Graph::own_element_id`] writes: `None` for any other text, another
    /// graph's id among them.
    pub fn own_id(&self, kind: char, text: &str) -> Option<u64> {
        let rest = text.strip_prefix(kind)?.strip_prefix(':')?;
        match self.ids_number() {
            None => rest.parse().ok(),
            Some(number) => {
                let (named, id) = rest.split_once(':')?;
                (named.parse() == Ok(number)).then(|| id.parse().ok())?
            }
        }
    }
}
