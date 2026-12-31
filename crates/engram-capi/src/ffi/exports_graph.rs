//! Typed graph operations, for a program that would rather not write
//! Cypher: create a node, follow a relationship, seek an index, call a
//! procedure.
//!
//! Each one runs ONE statement on its session, with its names quoted and its
//! values passed as parameters for you. So each is authorized, limited,
//! audited and made durable as the session's principal — there is nothing
//! here a restricted session can do that it could not do by typing the
//! Cypher — and each costs a statement. Inside a transaction they run
//! inside it.
//!
//! Labels are passed as one encoded list of strings, and properties as one
//! encoded map: build either with a writer. No bytes at all is the empty
//! list, or the empty map. A node's or relationship's id is its graph's own
//! and means nothing in another graph.

use super::marshal::{ErrorOut, Out, copy_floats, flag, truth, with_bytes, with_text};
use super::{EngramError, EngramResult, EngramSession};
use crate::safe::{guard, session as graph};

/// Create a node with these labels and properties. `id` receives its id.
///
/// # Safety
///
/// `labels` and `properties` are inputs of their lengths (rule 1). `id` is
/// a required out-parameter (rule 2). `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_graph_node_create(
    session: EngramSession,
    labels: *const u8,
    labels_len: usize,
    properties: *const u8,
    properties_len: usize,
    id: *mut u64,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        session,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `id` is writable, as this function's contract in
            // engram.h requires (rule 2).
            let out = unsafe { Out::new("id", id) }?;
            // SAFETY: `labels` is readable for `labels_len` bytes and
            // `properties` for `properties_len`, for the whole call, as
            // this function's contract in engram.h requires (rule 1);
            // neither borrow leaves its closure.
            let created = unsafe {
                with_bytes("labels", labels, labels_len, |labels| {
                    with_bytes("properties", properties, properties_len, |properties| {
                        graph::node_create(session, labels, properties)
                    })
                })
            }?;
            out.put(created);
            Ok(())
        },
    )
}

/// The node with this id, as a result: one row with the node in a column
/// named `n`, or no row when there is none the session may see.
///
/// # Safety
///
/// `result_out` is a required out-parameter (rule 2). `error_out` may be
/// null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_graph_node_get(
    session: EngramSession,
    id: u64,
    result_out: *mut EngramResult,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        session,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `result_out` is writable, as this function's contract
            // in engram.h requires (rule 2).
            let out = unsafe { Out::new("result_out", result_out) }?;
            out.put(graph::node_get(session, id)?);
            Ok(())
        },
    )
}

/// Set these properties on a node, keeping its others. A property set to
/// null is removed. `found` receives 0 when there is no such node.
///
/// # Safety
///
/// `properties` is an input of `properties_len` bytes (rule 1). `found` is
/// a required out-parameter (rule 2). `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_graph_node_set_properties(
    session: EngramSession,
    id: u64,
    properties: *const u8,
    properties_len: usize,
    found: *mut i32,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        session,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `found` is writable, as this function's contract in
            // engram.h requires (rule 2).
            let out = unsafe { Out::new("found", found) }?;
            // SAFETY: `properties` is readable for `properties_len` bytes
            // for the whole call, as this function's contract in engram.h
            // requires (rule 1); the borrow does not leave its closure.
            let was_there = unsafe {
                with_bytes("properties", properties, properties_len, |properties| {
                    graph::node_set_properties(session, id, properties)
                })
            }?;
            out.put(flag(was_there));
            Ok(())
        },
    )
}

/// Delete a node. With `detach` 1 its relationships go with it; with 0, a
/// node that still has relationships is refused
/// (`ENGRAM_ERR_CONSTRAINT_VIOLATION`). `found` receives 0 when there is no
/// such node.
///
/// # Safety
///
/// `found` is a required out-parameter (rule 2). `error_out` may be null
/// (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_graph_node_delete(
    session: EngramSession,
    id: u64,
    detach: i32,
    found: *mut i32,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        session,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `found` is writable, as this function's contract in
            // engram.h requires (rule 2).
            let out = unsafe { Out::new("found", found) }?;
            let detach = truth("detach", detach)?;
            out.put(flag(graph::node_delete(session, id, detach)?));
            Ok(())
        },
    )
}

/// Add labels to a node. `found` receives 0 when there is no such node.
///
/// # Safety
///
/// `labels` is an input of `labels_len` bytes (rule 1). `found` is a
/// required out-parameter (rule 2). `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_graph_node_add_labels(
    session: EngramSession,
    id: u64,
    labels: *const u8,
    labels_len: usize,
    found: *mut i32,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        session,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `found` is writable, as this function's contract in
            // engram.h requires (rule 2).
            let out = unsafe { Out::new("found", found) }?;
            // SAFETY: `labels` is readable for `labels_len` bytes for the
            // whole call, as this function's contract in engram.h requires
            // (rule 1); the borrow does not leave its closure.
            let was_there = unsafe {
                with_bytes("labels", labels, labels_len, |labels| {
                    graph::node_add_labels(session, id, labels)
                })
            }?;
            out.put(flag(was_there));
            Ok(())
        },
    )
}

/// Remove labels from a node. `found` receives 0 when there is no such
/// node.
///
/// # Safety
///
/// `labels` is an input of `labels_len` bytes (rule 1). `found` is a
/// required out-parameter (rule 2). `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_graph_node_remove_labels(
    session: EngramSession,
    id: u64,
    labels: *const u8,
    labels_len: usize,
    found: *mut i32,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        session,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `found` is writable, as this function's contract in
            // engram.h requires (rule 2).
            let out = unsafe { Out::new("found", found) }?;
            // SAFETY: `labels` is readable for `labels_len` bytes for the
            // whole call, as this function's contract in engram.h requires
            // (rule 1); the borrow does not leave its closure.
            let was_there = unsafe {
                with_bytes("labels", labels, labels_len, |labels| {
                    graph::node_remove_labels(session, id, labels)
                })
            }?;
            out.put(flag(was_there));
            Ok(())
        },
    )
}

/// Create a relationship of type `rel_type` from the node `start` to the
/// node `end`, with these properties. `id` receives its id. Refused when
/// either node is missing.
///
/// # Safety
///
/// `rel_type` and `properties` are inputs of their lengths (rule 1). `id`
/// is a required out-parameter (rule 2). `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_graph_relationship_create(
    session: EngramSession,
    start: u64,
    rel_type: *const u8,
    rel_type_len: usize,
    end: u64,
    properties: *const u8,
    properties_len: usize,
    id: *mut u64,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        session,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `id` is writable, as this function's contract in
            // engram.h requires (rule 2).
            let out = unsafe { Out::new("id", id) }?;
            // SAFETY: `rel_type` is readable for `rel_type_len` bytes and
            // `properties` for `properties_len`, for the whole call, as
            // this function's contract in engram.h requires (rule 1);
            // neither borrow leaves its closure.
            let created = unsafe {
                with_text("rel_type", rel_type, rel_type_len, |rel_type| {
                    with_bytes("properties", properties, properties_len, |properties| {
                        graph::relationship_create(session, start, rel_type, end, properties)
                    })
                })
            }?;
            out.put(created);
            Ok(())
        },
    )
}

/// The relationship with this id, as a result: one row with the
/// relationship in a column named `r`, or no row when there is none.
///
/// # Safety
///
/// `result_out` is a required out-parameter (rule 2). `error_out` may be
/// null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_graph_relationship_get(
    session: EngramSession,
    id: u64,
    result_out: *mut EngramResult,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        session,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `result_out` is writable, as this function's contract
            // in engram.h requires (rule 2).
            let out = unsafe { Out::new("result_out", result_out) }?;
            out.put(graph::relationship_get(session, id)?);
            Ok(())
        },
    )
}

/// Delete a relationship. `found` receives 0 when there is no such
/// relationship.
///
/// # Safety
///
/// `found` is a required out-parameter (rule 2). `error_out` may be null
/// (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_graph_relationship_delete(
    session: EngramSession,
    id: u64,
    found: *mut i32,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        session,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `found` is writable, as this function's contract in
            // engram.h requires (rule 2).
            let out = unsafe { Out::new("found", found) }?;
            out.put(flag(graph::relationship_delete(session, id)?));
            Ok(())
        },
    )
}

/// A node's neighbours, as a result: one row for each relationship
/// followed, the relationship in a column named `r` and the node at its
/// other end in `m`.
///
/// `direction` is an `ENGRAM_DIRECTION_*`. A non-empty `rel_type` holds it
/// to relationships of that type.
///
/// # Safety
///
/// `rel_type` is an input of `rel_type_len` bytes (rule 1). `result_out` is
/// a required out-parameter (rule 2). `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_graph_neighbors(
    session: EngramSession,
    id: u64,
    direction: i32,
    rel_type: *const u8,
    rel_type_len: usize,
    result_out: *mut EngramResult,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        session,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `result_out` is writable, as this function's contract
            // in engram.h requires (rule 2).
            let out = unsafe { Out::new("result_out", result_out) }?;
            // SAFETY: `rel_type` is readable for `rel_type_len` bytes for
            // the whole call, as this function's contract in engram.h
            // requires (rule 1); the borrow does not leave its closure.
            let result = unsafe {
                with_text("rel_type", rel_type, rel_type_len, |rel_type| {
                    graph::neighbors(session, id, direction, rel_type)
                })
            }?;
            out.put(result);
            Ok(())
        },
    )
}

/// The nodes carrying `label` whose `property` equals `value`, as a result:
/// one row a node, in a column named `n`. Seeks a range index on that
/// property when there is one.
///
/// `value` is one encoded value: write it with a writer.
///
/// # Safety
///
/// `label`, `property` and `value` are inputs of their lengths (rule 1).
/// `result_out` is a required out-parameter (rule 2). `error_out` may be
/// null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_graph_find_nodes(
    session: EngramSession,
    label: *const u8,
    label_len: usize,
    property: *const u8,
    property_len: usize,
    value: *const u8,
    value_len: usize,
    result_out: *mut EngramResult,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        session,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `result_out` is writable, as this function's contract
            // in engram.h requires (rule 2).
            let out = unsafe { Out::new("result_out", result_out) }?;
            // SAFETY: `label`, `property` and `value` are each readable for
            // their length for the whole call, as this function's contract
            // in engram.h requires (rule 1); no borrow leaves its closure.
            let result = unsafe {
                with_text("label", label, label_len, |label| {
                    with_text("property", property, property_len, |property| {
                        with_bytes("value", value, value_len, |value| {
                            graph::find_nodes(session, label, property, value)
                        })
                    })
                })
            }?;
            out.put(result);
            Ok(())
        },
    )
}

/// How many nodes there are: carrying `label`, or — with an empty `label` —
/// of any label.
///
/// # Safety
///
/// `label` is an input of `label_len` bytes (rule 1). `count` is a required
/// out-parameter (rule 2). `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_graph_count_nodes(
    session: EngramSession,
    label: *const u8,
    label_len: usize,
    count: *mut u64,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        session,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `count` is writable, as this function's contract in
            // engram.h requires (rule 2).
            let out = unsafe { Out::new("count", count) }?;
            // SAFETY: `label` is readable for `label_len` bytes for the
            // whole call, as this function's contract in engram.h requires
            // (rule 1); the borrow does not leave its closure.
            let counted = unsafe { with_text("label", label, label_len, |label| graph::count_nodes(session, label)) }?;
            out.put(counted);
            Ok(())
        },
    )
}

/// How many relationships there are: of type `rel_type`, or — with an empty
/// `rel_type` — of any type.
///
/// # Safety
///
/// `rel_type` is an input of `rel_type_len` bytes (rule 1). `count` is a
/// required out-parameter (rule 2). `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_graph_count_relationships(
    session: EngramSession,
    rel_type: *const u8,
    rel_type_len: usize,
    count: *mut u64,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        session,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `count` is writable, as this function's contract in
            // engram.h requires (rule 2).
            let out = unsafe { Out::new("count", count) }?;
            // SAFETY: `rel_type` is readable for `rel_type_len` bytes for
            // the whole call, as this function's contract in engram.h
            // requires (rule 1); the borrow does not leave its closure.
            let counted = unsafe {
                with_text("rel_type", rel_type, rel_type_len, |rel_type| {
                    graph::count_relationships(session, rel_type)
                })
            }?;
            out.put(counted);
            Ok(())
        },
    )
}

/// The `k` nodes nearest `vector` in the vector index named `index`, as a
/// result: one row a node, the node in a column named `node` and its
/// similarity in `score`.
///
/// `vector` points to `dimension` floats in this machine's byte order.
///
/// # Safety
///
/// `index` is an input of `index_len` bytes (rule 1). `vector` must be
/// readable for `dimension` 32-bit floats for the whole call; it may be
/// null only when `dimension` is 0, and need not be aligned. `result_out`
/// is a required out-parameter (rule 2). `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_graph_vector_search(
    session: EngramSession,
    index: *const u8,
    index_len: usize,
    vector: *const f32,
    dimension: usize,
    k: u32,
    result_out: *mut EngramResult,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        session,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `result_out` is writable, as this function's contract
            // in engram.h requires (rule 2).
            let out = unsafe { Out::new("result_out", result_out) }?;
            // SAFETY: `vector` is readable for `dimension` floats for the
            // whole call, as this function's contract in engram.h requires;
            // they are copied out, unaligned, before anything else happens.
            let query = unsafe { copy_floats("vector", vector, dimension) }?;
            // SAFETY: `index` is readable for `index_len` bytes for the
            // whole call, as this function's contract in engram.h requires
            // (rule 1); the borrow does not leave its closure.
            let result =
                unsafe { with_text("index", index, index_len, |index| graph::vector_search(session, index, query, k)) }?;
            out.put(result);
            Ok(())
        },
    )
}

/// The nodes matching `query` in the full-text index named `index`, as a
/// result: one row a node, the node in a column named `node` and its
/// relevance in `score`.
///
/// # Safety
///
/// `index` and `query` are inputs of their lengths (rule 1). `result_out`
/// is a required out-parameter (rule 2). `error_out` may be null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_graph_fulltext_search(
    session: EngramSession,
    index: *const u8,
    index_len: usize,
    query: *const u8,
    query_len: usize,
    result_out: *mut EngramResult,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        session,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `result_out` is writable, as this function's contract
            // in engram.h requires (rule 2).
            let out = unsafe { Out::new("result_out", result_out) }?;
            // SAFETY: `index` is readable for `index_len` bytes and `query`
            // for `query_len`, for the whole call, as this function's
            // contract in engram.h requires (rule 1); neither borrow leaves
            // its closure.
            let result = unsafe {
                with_text("index", index, index_len, |index| {
                    with_text("query", query, query_len, |query| {
                        graph::fulltext_search(session, index, query)
                    })
                })
            }?;
            out.put(result);
            Ok(())
        },
    )
}

/// Call a procedure by name — `db.labels`, `engram.algo.pageRank.stream` —
/// with these arguments, in order. The result has the procedure's own
/// columns.
///
/// `arguments` is one encoded list, or no bytes at all for none. A name
/// that is not dotted segments of letters, digits and underscores is
/// refused: a procedure's name cannot be quoted, so it is held to the shape
/// every one has.
///
/// # Safety
///
/// `name` and `arguments` are inputs of their lengths (rule 1).
/// `result_out` is a required out-parameter (rule 2). `error_out` may be
/// null (rule 3).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn engram_graph_call(
    session: EngramSession,
    name: *const u8,
    name_len: usize,
    arguments: *const u8,
    arguments_len: usize,
    result_out: *mut EngramResult,
    error_out: *mut EngramError,
) -> i32 {
    guard::call(
        session,
        // SAFETY: `error_out` is null or writable, as this function's
        // contract in engram.h requires (rule 3).
        unsafe { ErrorOut::new(error_out) },
        || {
            // SAFETY: `result_out` is writable, as this function's contract
            // in engram.h requires (rule 2).
            let out = unsafe { Out::new("result_out", result_out) }?;
            // SAFETY: `name` is readable for `name_len` bytes and
            // `arguments` for `arguments_len`, for the whole call, as this
            // function's contract in engram.h requires (rule 1); neither
            // borrow leaves its closure.
            let result = unsafe {
                with_text("name", name, name_len, |name| {
                    with_bytes("arguments", arguments, arguments_len, |arguments| {
                        graph::call(session, name, arguments)
                    })
                })
            }?;
            out.put(result);
            Ok(())
        },
    )
}
