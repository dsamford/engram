//! `engram.algo.astar.stream`: the cheapest route between two nodes that lie
//! somewhere, by A*.
//!
//! # What the coordinates are for, and what they never decide
//!
//! A* settles first the node whose cost so far, and an estimate of the cost
//! still ahead, are least together. With an estimate that is never more than
//! the true cost the first route to the target is the cheapest; with one that
//! may be more, it is some route. The great circle itself, in whatever unit, is
//! such an estimate only over weights of that unit or a smaller one: over hours
//! it answers a dearer route and does not say so.
//!
//! Here the estimate is the distance TIMES A RATE read off the projection: the
//! least that any of its edges costs for a unit of the distance between its
//! ends. No route to the target can be cheaper than the straight way at that
//! rate, whatever the weights measure, so the answer is the cheapest route
//! always, and the coordinates decide only how much of the graph is searched.
//! Where some edge between two places costs nothing the rate is 0, and the
//! search is Dijkstra's.
//!
//! That needs every edge looked at once, and a place for every node: one node
//! without a place could be a bridge no rate accounts for, and it is refused by
//! name.
//!
//! # What it holds
//!
//! For a node, its place, its cost and the node before it; for the search's
//! queue, an entry each time a node's cost falls, no more than the edges in all
//! but for rounding. All of it stands on the statement's meter, the queue's as
//! it grows. The values the places are read from are held for
//! `GATHERED_AT_ONCE` nodes at a time.

use std::cmp::Reverse;
use std::collections::{BTreeSet, BinaryHeap};

use engram_cypher::{PointValue, Srid, Value};
use engram_observe::counted;

use super::centrality::refuse_unusable_weights;
use super::graph::{AlgoGraph, AlgoProjection};
use super::modes::AlgoConfig;
use super::proc::{CallError, Row};
use crate::cancel::{cancel_requested, every};
use crate::stmt_memory::Charge;
use crate::{ColumnFamily, Graph, RunError};

/// The name a refusal carries.
const NAME: &str = "engram.algo.astar";

/// The properties a node's place is read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Coordinates {
    /// `latitudeProperty` and `longitudeProperty`: two numbers, in degrees.
    Degrees {
        /// The latitude's property.
        latitude: String,
        /// The longitude's.
        longitude: String,
    },
    /// `pointProperty`: one point.
    Point(String),
}

impl Coordinates {
    /// What the three configuration keys name together.
    pub(super) fn named(
        latitude: Option<String>,
        longitude: Option<String>,
        point: Option<String>,
    ) -> Result<Option<Coordinates>, String> {
        match (latitude, longitude, point) {
            (None, None, None) => Ok(None),
            (Some(latitude), Some(longitude), None) => Ok(Some(Coordinates::Degrees { latitude, longitude })),
            (None, None, Some(p)) => Ok(Some(Coordinates::Point(p))),
            (_, _, Some(_)) => Err("`pointProperty` says where a node is by itself; it cannot be combined with \
                                    `latitudeProperty` or `longitudeProperty`"
                .into()),
            _ => Err("`latitudeProperty` and `longitudeProperty` say together where a node is, and one of them is \
                      lacking"
                .into()),
        }
    }

    /// The properties, in the order [`Coordinates::place`] takes their values.
    fn properties(&self) -> Vec<&String> {
        match self {
            Coordinates::Degrees { latitude, longitude } => vec![latitude, longitude],
            Coordinates::Point(p) => vec![p],
        }
    }

    /// What a node must hold, for the refusal of one that does not.
    fn wanted(&self) -> String {
        match self {
            Coordinates::Degrees { latitude, longitude } => format!(
                "a latitude from -90 to 90 as `{latitude}` and a longitude as `{longitude}`, both finite numbers"
            ),
            Coordinates::Point(p) => format!("a point as `{p}`"),
        }
    }

    /// The place these values are, if they are one.
    ///
    /// A height is left out of a place on the Earth: a distance that counts it
    /// is taken on a sphere of its own for every pair, and three of those are
    /// no triangle, which the estimate stands on.
    fn place(&self, values: &[Option<Value>; 2]) -> Option<PointValue> {
        let number = |v: &Option<Value>| match v {
            Some(Value::Int(i)) => Some(*i as f64),
            Some(Value::Float(f)) => Some(*f),
            _ => None,
        };
        match self {
            Coordinates::Degrees { .. } => {
                let (latitude, longitude) = (number(&values[0])?, number(&values[1])?);
                PointValue::new(Srid::Wgs84, &[longitude, latitude]).ok()
            }
            Coordinates::Point(_) => match &values[0] {
                Some(Value::Point(p)) if p.srid().is_geographic() => {
                    PointValue::new(Srid::Wgs84, &[p.x(), p.y()]).ok()
                }
                Some(Value::Point(p)) => Some(*p),
                _ => None,
            },
        }
    }
}

/// What the search holds of each node, in bytes: its place, its cost and the
/// node before it.
const PER_NODE: u64 =
    (std::mem::size_of::<PointValue>() + std::mem::size_of::<f64>() + std::mem::size_of::<u32>()) as u64;

/// How many nodes' values are read in one gather: a gather hears no stop, and
/// its values are let go of before the next.
const GATHERED_AT_ONCE: usize = 4096;

/// A queued node: its cost and estimate together, the node, and its cost when
/// it was queued. The first and the last are the bits of numbers that are not
/// negative, which order as the numbers do, so with the node between them no
/// two entries tie and the order they are taken in is the graph's alone.
type Queued = Reverse<(u64, u32, u64)>;

/// A route: its nodes, and what it cost to reach each.
struct Route {
    nodes: Vec<u32>,
    costs: Vec<f64>,
}

/// The least that an edge costs for a unit of the distance between its ends, a
/// millionth less for the rounding of a distance; 0 where there is no such
/// edge. Told to stop it returns 0, and the search after it stops.
fn least_rate(g: &AlgoGraph, places: &[PointValue]) -> f64 {
    let mut least = f64::INFINITY;
    for v in 0..g.len() as u32 {
        if every(v) && cancel_requested() {
            return 0.0;
        }
        let weights = g.weights_of(v);
        for (k, &u) in g.neighbours(v).iter().enumerate() {
            // Two places of two systems have no distance: as if endless, which
            // makes the rate 0.
            let far = places[v as usize].distance(&places[u as usize]).unwrap_or(f64::INFINITY);
            if far > 0.0 {
                least = least.min(weights.map_or(1.0, |w| w[k]) / far);
            }
        }
    }
    if least.is_finite() { least * (1.0 - 1e-6) } else { 0.0 }
}

/// The cheapest route from `from` to `to`, `None` where there is none. The
/// weights are finite and none is negative ([`refuse_unusable_weights`]).
///
/// A node whose cost falls after it was settled is queued again, so rounding in
/// an estimate costs a second look and never a dearer route.
fn cheapest(
    g: &AlgoGraph,
    places: &[PointValue],
    from: u32,
    to: u32,
    held: &mut Charge,
    holds: u64,
) -> Result<Option<Route>, RunError> {
    let rate = least_rate(g, places);
    let goal = places[to as usize];
    let ahead = |v: u32| {
        let estimate = rate * places[v as usize].distance(&goal).unwrap_or(0.0);
        if estimate.is_finite() { estimate } else { 0.0 }
    };
    let mut cost = vec![f64::INFINITY; g.len()];
    let mut before = vec![u32::MAX; g.len()];
    let mut queue: BinaryHeap<Queued> = BinaryHeap::new();
    cost[from as usize] = 0.0;
    queue.push(Reverse((ahead(from).to_bits(), from, 0)));
    let mut taken = 0u32;
    while let Some(Reverse((_, v, bits))) = queue.pop() {
        if every(taken) {
            crate::cancel::check()?;
            held.set(holds.saturating_add((queue.capacity() * std::mem::size_of::<Queued>()) as u64))?;
        }
        taken = taken.wrapping_add(1);
        let so_far = f64::from_bits(bits);
        if so_far > cost[v as usize] {
            continue; // reached more cheaply since it was queued
        }
        if v == to {
            break;
        }
        let weights = g.weights_of(v);
        for (k, &u) in g.neighbours(v).iter().enumerate() {
            let next = so_far + weights.map_or(1.0, |w| w[k]);
            if next < cost[u as usize] {
                cost[u as usize] = next;
                before[u as usize] = v;
                queue.push(Reverse(((next + ahead(u)).to_bits(), u, next.to_bits())));
            }
        }
    }
    if !cost[to as usize].is_finite() {
        return Ok(None);
    }
    let mut nodes = vec![to];
    let mut at = to;
    while at != from {
        at = before[at as usize];
        if at == u32::MAX {
            return Ok(None);
        }
        nodes.push(at);
    }
    nodes.reverse();
    let costs = nodes.iter().map(|v| cost[*v as usize]).collect();
    Ok(Some(Route { nodes, costs }))
}

/// A run's refusal as the call's.
pub(super) fn refused(e: RunError) -> CallError {
    match e {
        RunError::StatementMemory { held_mb } => CallError::StatementMemory { held_mb },
        RunError::Forbidden(why) => CallError::Forbidden(why),
        e => CallError::Semantic(e.to_string()),
    }
}

impl Graph {
    /// Where each of `ids`, ascending, is. The properties are ones the call's
    /// configuration names, which `access::hold_call` held to the session
    /// before this; they are read as a projection's weights are
    /// (`build.rs`): in gathers of what is committed, or, in a
    /// transaction with writes of its own, each node through them.
    fn algo_places(&self, ids: &[u64], by: &Coordinates) -> Result<Vec<PointValue>, CallError> {
        let properties = by.properties();
        let own_writes = self.in_txn_with_writes();
        let want: BTreeSet<String> = properties.iter().map(|p| (*p).clone()).collect();
        let mut places: Vec<PointValue> = Vec::with_capacity(ids.len());
        for part in ids.chunks(GATHERED_AT_ONCE) {
            let mut columns: Vec<Vec<(u64, Value)>> = Vec::with_capacity(properties.len());
            if !own_writes {
                for p in &properties {
                    let column = self.column_entries_gather(ColumnFamily::Nodes, p, part);
                    columns.push(column.map_err(|e| refused(e.into()))?);
                }
            }
            for id in part {
                if every(places.len() as u32) {
                    crate::cancel::check().map_err(refused)?;
                }
                let mut values: [Option<Value>; 2] = [None, None];
                if own_writes {
                    if let Some(Value::Node { props, .. }) =
                        self.node_projected(*id, &want).map_err(|e| refused(e.into()))?
                    {
                        for (to, p) in values.iter_mut().zip(&properties) {
                            *to = props.get(p.as_str()).cloned();
                        }
                    }
                } else {
                    for (to, column) in values.iter_mut().zip(&columns) {
                        *to = column.binary_search_by_key(id, |(at, _)| *at).ok().map(|at| column[at].1.clone());
                    }
                }
                let Some(place) = by.place(&values) else {
                    return Err(CallError::Semantic(format!(
                        "{NAME}: node {id} has no place: every node of the projection must hold {}. Narrow the projection \
                         with `nodeLabels`, or give the node one.",
                        by.wanted()
                    )));
                };
                if places.first().is_some_and(|first| first.srid() != place.srid()) {
                    return Err(CallError::Semantic(format!(
                        "{NAME}: node {id} and node {} hold points of two coordinate systems, between which there is no \
                         distance",
                        ids[0]
                    )));
                }
                places.push(place);
            }
        }
        Ok(places)
    }

    /// `engram.algo.astar.stream`: one row for the route, or none where there
    /// is no route. See the module.
    pub(super) fn algo_astar(&self, cfg: &AlgoConfig) -> Result<Vec<Row>, CallError> {
        let (Some(source), Some(target)) = (cfg.source, cfg.target) else {
            return Err(format!("`{NAME}.stream` needs both `sourceNode` and `targetNode`").into());
        };
        let Some(by) = &cfg.coordinates else {
            return Err(format!(
                "`{NAME}.stream` needs `latitudeProperty` and `longitudeProperty`, or a `pointProperty`: where the \
                 nodes are"
            )
            .into());
        };
        let g = match &cfg.named {
            // Priced when it was built.
            Some(handle) => AlgoProjection::new(self.named_projection(handle)?),
            None => {
                self.algo_price(NAME, &cfg.projection, PER_NODE, false).map_err(|r| r.to_string())?;
                self.algo_graph(&cfg.projection).map_err(super::build::unread)?
            }
        };
        let end = |id: i64| {
            u64::try_from(id)
                .ok()
                .and_then(|id| g.offset_of(id))
                .ok_or_else(|| format!("{NAME}: node {id} is not in this projection"))
        };
        let (from, to) = (end(source)?, end(target)?);
        let mut held = Charge::new();
        // Beside the projection, which is charged where it is held.
        let holds = (g.len() as u64).saturating_mul(PER_NODE);
        held.set(holds).map_err(refused)?;
        refuse_unusable_weights(&g, NAME)?;
        let places = self.algo_places(&g.ids, by)?;
        let route = cheapest(&g, &places, from, to, &mut held, holds).map_err(refused)?;
        // Told to stop between two of the search's looks: never an answer.
        crate::cancel::check().map_err(refused)?;
        counted!("algo.astar runs");
        let Some(route) = route else {
            return Ok(Vec::new());
        };
        let ids: Vec<Value> = route.nodes.iter().map(|v| Value::Int(g.id_of(*v) as i64)).collect();
        let total = route.costs.last().copied().unwrap_or(0.0);
        let costs: Vec<Value> = route.costs.into_iter().map(Value::Float).collect();
        Ok(vec![vec![
            ("index", Value::Int(0)),
            ("sourceNode", Value::Int(source)),
            ("targetNode", Value::Int(target)),
            ("totalCost", Value::Float(total)),
            ("nodeIds", Value::List(ids.into())),
            ("costs", Value::List(costs.into())),
            ("asOf", Value::Int(g.as_of as i64)),
        ]])
    }
}
