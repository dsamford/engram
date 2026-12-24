//! The corpora of the tenant-isolation differential (remediation plan V1):
//! the benchmark statement corpora over a colliding social network, and a
//! hand-written network and battery ([`Hand`], [`HAND_BATTERY`]).
//!
//! The network has the LDBC SNB shape `engram-bench`'s generators load:
//! Person, Message+Post, Message+Comment, Forum, Tag, TagClass,
//! Organisation+University, Organisation+Company, Place+Continent,
//! Place+Country and Place+City, with dense `id`s per label family and one id
//! space for Posts and Comments. So the LSQB battery
//! (`crates/engram-bench/catalogue/statements.json`) and the SNB Interactive
//! reads (`catalogue/snb-interactive.json`) run on it as they are written.
//!
//! The SNB BI catalogue (`catalogue/snb-bi.json`) is not among them. Its
//! statements bind `$name` parameters rather than take `${name}` text; more
//! than half of them bind a DATETIME and read dates through temporal
//! accessors (`message.creationDate.year`), which a network that keeps its
//! dates as integer milliseconds cannot answer; and three of them have no
//! Cypher text at all.
//!
//! Two tenants' networks collide wherever a per-graph structure could be
//! confused for another graph's. Every count of nodes and relationships
//! follows from the scale alone, so both tenants mint the same node and
//! relationship ids and the same `id` values. The label and type names are
//! the same, but for one label, one type and one property each tenant alone
//! has ([`own_names`]). Each tenant mints its property names in its own
//! order, so one token number names different properties in the two. The
//! topology, every value and every string's prefix come from the tenant's
//! own seed.
//!
//! The hand-written network is small, and its battery reaches the engine's
//! paths one at a time: label scans, index seeks and ranges, string
//! predicates, traversals, variable-length and shortest paths, aggregation,
//! OPTIONAL MATCH, full-text search and graph algorithms. Its two tenants
//! collide the same way: the same build and ids, but for their own names,
//! and one token number for one tenant's `name` and the other's `age`.
//!
//! Nothing here names a transport: each build is Cypher text, and the
//! statements are Cypher text — the benchmark's bound from the generated
//! data, as `engram-bench`'s `catalogue::render` binds them, rather than
//! from a query. The same networks can be sent through the graph layer or
//! over Bolt.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use engram_cypher::Value;
use engram_cypher::json::from_json;

/// The LSQB battery, as `engram-bench` sends it.
const LSQB: &str = include_str!("../../../engram-bench/catalogue/statements.json");
/// The SNB Interactive reads, as `engram-bench` sends them.
const SNB: &str = include_str!("../../../engram-bench/catalogue/snb-interactive.json");

/// Every property name the network writes, in the order the first tenant
/// mints them. The second mints them in reverse.
pub const PROPERTIES: [&str; 21] = [
    "id",
    "name",
    "url",
    "type",
    "firstName",
    "lastName",
    "gender",
    "birthday",
    "creationDate",
    "locationIP",
    "browserUsed",
    "email",
    "speaks",
    "title",
    "content",
    "imageFile",
    "length",
    "language",
    "classYear",
    "workFrom",
    "joinDate",
];

/// Schema names long enough that finding one in the log cannot be chance:
/// every label, relationship type and property name the network writes of
/// five bytes or more. The shorter ones — the labels `Tag`, `City`, `Post`
/// and `Seed`, the properties `id`, `name`, `url` and `type` — are left out,
/// because a run of four bytes or fewer can turn up by chance in a log's
/// ciphertext and binary keys. A store that keys its dictionary writes none
/// of these.
pub const SCHEMA_NAMES: &[&str] = &[
    "Person",
    "Message",
    "Comment",
    "Forum",
    "Place",
    "TagClass",
    "Organisation",
    "University",
    "Company",
    "Continent",
    "Country",
    "IS_LOCATED_IN",
    "IS_PART_OF",
    "IS_SUBCLASS_OF",
    "HAS_TYPE",
    "STUDY_AT",
    "WORK_AT",
    "HAS_INTEREST",
    "KNOWS",
    "HAS_MODERATOR",
    "HAS_MEMBER",
    "CONTAINER_OF",
    "HAS_CREATOR",
    "HAS_TAG",
    "REPLY_OF",
    "LIKES",
    "firstName",
    "lastName",
    "gender",
    "birthday",
    "creationDate",
    "locationIP",
    "browserUsed",
    "email",
    "speaks",
    "title",
    "content",
    "imageFile",
    "length",
    "language",
    "classYear",
    "workFrom",
    "joinDate",
];

const CONTINENTS: usize = 2;
const COUNTRIES: usize = 4;
const CITIES: usize = 8;
const CLASSES: usize = 5;
const TAGS: usize = 16;
const UNIVERSITIES: usize = 3;
const COMPANIES: usize = 4;
const POSTS_PER_FORUM: usize = 3;
const COMMENTS_PER_POST: usize = 3;
const MEMBERS_PER_FORUM: usize = 4;
const INTERESTS_PER_PERSON: usize = 3;
const LIKES_PER_PERSON: usize = 3;

/// 2010-01-01T00:00:00Z, in milliseconds: where the network's clock starts.
const T0: i64 = 1_262_304_000_000;
/// Two years, in seconds: the span its dates are drawn from.
const SPAN_SECS: u64 = 63_072_000;

const FIRST: [&str; 8] = ["Ann", "Bo", "Cai", "Dee", "Eli", "Fay", "Gus", "Hal"];
const LAST: [&str; 6] = ["Ames", "Boyd", "Cole", "Dunn", "Eads", "Ford"];
const BROWSERS: [&str; 3] = ["Firefox", "Chrome", "Safari"];

/// The statement that mints a label, a relationship type and a property
/// the tenant tagged `tag` alone has — `Only<TAG>`, `ONLY_<TAG>` and
/// `only<TAG>` — after every name the networks share. Every other name
/// collides by design, so a catalogue answered from every graph's names at
/// once, the store's rather than the graph's, would answer each tenant what
/// its own graph holds, but for these: they are what tells the two apart
/// (ledger L-1251).
pub fn own_names(tag: &str) -> String {
    let [label, rel, prop] = own_schema_names(tag);
    format!("CREATE (:{label} {{{prop}: 1}})-[:{rel}]->(:{label} {{{prop}: 2}})")
}

/// The names [`own_names`] mints for the tenant tagged `tag`: its label
/// `Only<TAG>`, its relationship type `ONLY_<TAG>` and its property
/// `only<TAG>`, each five bytes or more, so they can be searched for in a
/// log or on disk as [`SCHEMA_NAMES`] are.
pub fn own_schema_names(tag: &str) -> [String; 3] {
    let own = tag.to_uppercase();
    [format!("Only{own}"), format!("ONLY_{own}"), format!("only{own}")]
}

/// The statements the reduced isolation matrix runs in every cell, of the
/// graph layer and over Bolt alike: triangles, an optional match, an
/// anti-join, a profile, a relationship's property, a reply thread walked
/// through `REPLY_OF*0..`, two-hop circles with an aggregation, a forum
/// membership window, a tag-class hierarchy, and a shortest path.
pub const SUBSET: &[&str] = &[
    "lsqb q3", "lsqb q7", "lsqb q8", "snb IS1", "snb IS3", "snb IS6", "snb IC2", "snb IC5", "snb IC9", "snb IC12",
    "snb IC13",
];

/// The counters a statement moves when one of its stages ran on the morsel
/// executor. Each fires where a stage handed its work to the executor, not
/// where a lane was merely chosen — `algo.fixpoint parallel` fires for any
/// algorithm on an armed graph, though below the vertex floor it runs on one
/// thread — or a statement that ran serially would count as six wide. One
/// list for both layers' six-wide cells: the graph layer reads it from a
/// statement's trace, the server's from the counters its log names.
pub const PARALLEL: &[&str] = &[
    "interp.stage drove its input in parallel",
    "interp.stage drove its continuation in parallel",
    "interp.seed scan driven in parallel",
    "interp.seed scan took a parallel aggregation's share",
    "interp.expand parallel",
    "interp.pipeline fold parallel",
    "interp.pipeline optional fold parallel",
    "interp.pipeline var-length BFS parallel",
    "interp.pipeline group fold ran on the executor",
    "interp.projection evaluated its heavy items on the morsel executor",
    "algo.fixpoint morsels above one",
];

/// What makes one tenant's network its own.
#[derive(Clone, Copy, Debug)]
pub struct Flavour {
    /// The prefix of every string value, so an answer is visibly the
    /// tenant's own.
    pub tag: &'static str,
    /// Drives the topology and every value.
    pub seed: u64,
    /// Each person knows the persons this many ids on: a topology of the
    /// tenant's own, with triangles in it (one offset is the sum of the other
    /// two).
    pub hops: [usize; 3],
    /// Whether the property names are minted in reverse — the lever that
    /// makes one token number name different properties in two tenants.
    pub reversed: bool,
}

/// SplitMix64, the generator `engram-bench`'s `snbgen` draws from.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    /// A date in milliseconds, whole seconds after `from` and within `span`
    /// seconds of it.
    fn after(&mut self, from: i64, span: u64) -> i64 {
        from + 1000 * (1 + (self.next() % span.max(1)) as i64)
    }

    /// `k` distinct values below `n`.
    fn distinct(&mut self, k: usize, n: usize) -> Vec<usize> {
        let mut out: Vec<usize> = Vec::with_capacity(k);
        while out.len() < k.min(n) {
            let v = self.below(n);
            if !out.contains(&v) {
                out.push(v);
            }
        }
        out
    }
}

/// Days from 1970-01-01 to a civil date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let (m, d) = (i64::from(m), i64::from(d));
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

struct Person {
    first: String,
    last: String,
    gender: &'static str,
    birthday: i64,
    month: u32,
    day: u32,
    created: i64,
    ip: String,
    browser: &'static str,
    email: String,
    speaks: Vec<&'static str>,
    city: usize,
}

struct Forum {
    title: String,
    created: i64,
    moderator: usize,
    members: Vec<(usize, i64)>,
    tags: Vec<usize>,
}

struct Message {
    post: bool,
    created: i64,
    ip: String,
    browser: &'static str,
    content: Option<String>,
    image: Option<String>,
    length: i64,
    language: Option<&'static str>,
    creator: usize,
    country: usize,
    tags: Vec<usize>,
    /// The message a comment replies to.
    reply_of: Option<usize>,
    /// The forum that holds a post.
    forum: Option<usize>,
}

/// One tenant's social network.
pub struct Social {
    flavour: Flavour,
    country_continent: Vec<usize>,
    city_country: Vec<usize>,
    class_parent: Vec<Option<usize>>,
    tag_class: Vec<usize>,
    university_city: Vec<usize>,
    company_country: Vec<usize>,
    persons: Vec<Person>,
    knows: Vec<(usize, usize, i64)>,
    study: Vec<(usize, usize, i64)>,
    work: Vec<(usize, usize, i64)>,
    interests: Vec<(usize, usize)>,
    forums: Vec<Forum>,
    messages: Vec<Message>,
    likes: Vec<(usize, usize, i64)>,
}

/// One corpus statement, bound for one tenant.
pub struct Bound {
    /// The family and the statement's name in its catalogue: `lsqb q1`,
    /// `snb IC3`.
    pub name: String,
    /// The text, with every parameter substituted.
    pub text: String,
}

/// A string as a Cypher literal. The network's strings never hold a quote
/// or a backslash, and a statement is never escaped quietly into another.
fn s(v: &str) -> String {
    assert!(!v.contains(['\'', '\\']), "a corpus string holds a quote: {v}");
    format!("'{v}'")
}

fn opt(v: &Option<String>) -> String {
    v.as_deref().map_or_else(|| "null".to_string(), s)
}

/// `UNWIND [rows] AS r <body>`: one build step over literal rows.
fn unwind(rows: Vec<String>, body: &str) -> String {
    format!("UNWIND [{}] AS r {body}", rows.join(", "))
}

/// The relationships `(src {id: r[0]})-[:ty]->(dst {id: r[1]})`, with the
/// one property `prop` from `r[2]` when there is one.
fn edges(src: &str, ty: &str, dst: &str, prop: Option<&str>, rows: Vec<(usize, usize, Option<i64>)>) -> String {
    let rows = rows
        .into_iter()
        .map(|(a, b, v)| match v {
            Some(v) => format!("[{a}, {b}, {v}]"),
            None => format!("[{a}, {b}]"),
        })
        .collect();
    let props = prop.map_or_else(String::new, |p| format!(" {{{p}: r[2]}}"));
    unwind(
        rows,
        &format!("MATCH (a:{src} {{id: r[0]}}), (b:{dst} {{id: r[1]}}) CREATE (a)-[:{ty}{props}]->(b)"),
    )
}

/// Substitute `${name}` placeholders, as `engram-bench`'s `catalogue::render`
/// does: an unknown one is left in place, so it fails loudly.
fn render(template: &str, params: &BTreeMap<&str, String>) -> String {
    let mut out = String::with_capacity(template.len() + 32);
    let mut rest = template;
    while let Some(at) = rest.find("${") {
        let (head, tail) = rest.split_at(at);
        out.push_str(head);
        if let Some(close) = tail[2..].find('}')
            && let Some(v) = params.get(&tail[2..2 + close])
        {
            out.push_str(v);
            rest = &tail[2 + close + 1..];
            continue;
        }
        out.push_str("${");
        rest = &tail[2..];
    }
    out.push_str(rest);
    out
}

/// `doc` at `path`, through maps.
fn at<'v>(doc: &'v Value, path: &[&str]) -> &'v Value {
    path.iter().fold(doc, |v, k| match v {
        Value::Map(m) => m.get(*k).unwrap_or_else(|| panic!("the catalogue has no `{k}` in {path:?}")),
        other => panic!("the catalogue's {path:?} crosses a non-map: {other:?}"),
    })
}

fn text(v: &Value) -> &str {
    match v {
        Value::Str(s) => s,
        other => panic!("a catalogue text that is not a string: {other:?}"),
    }
}

impl Social {
    /// The network of `persons` persons a tenant of this flavour builds.
    pub fn generate(flavour: Flavour, persons: usize) -> Social {
        assert!(persons >= 16, "too few persons for the offsets and memberships");
        let tag = flavour.tag;
        let mut rng = Rng(flavour.seed ^ 0x9E37_79B9_7F4A_7C15);
        let country_continent = (0..COUNTRIES).map(|_| rng.below(CONTINENTS)).collect();
        let city_country = (0..CITIES).map(|i| if i < COUNTRIES { i } else { rng.below(COUNTRIES) }).collect();
        // A tree: every class below the root has a parent of a lower id.
        let class_parent = (0..CLASSES).map(|i| (i > 0).then(|| rng.below(i))).collect();
        let tag_class = (0..TAGS).map(|_| rng.below(CLASSES)).collect();
        let university_city = (0..UNIVERSITIES).map(|_| rng.below(CITIES)).collect();
        let company_country = (0..COMPANIES).map(|_| rng.below(COUNTRIES)).collect();

        let mut people = Vec::with_capacity(persons);
        let (mut study, mut work, mut interests) = (Vec::new(), Vec::new(), Vec::new());
        for i in 0..persons {
            let first = format!("{tag}-{}", FIRST[rng.below(FIRST.len())]);
            let last = format!("{tag}-{}", LAST[rng.below(LAST.len())]);
            let (y, m, d) = (1980 + rng.below(20) as i64, 1 + rng.below(12) as u32, 1 + rng.below(28) as u32);
            people.push(Person {
                email: format!("{first}.{last}.{i}@{tag}.example"),
                first,
                last,
                gender: if rng.below(2) == 0 { "male" } else { "female" },
                birthday: days_from_civil(y, m, d) * 86_400_000,
                month: m,
                day: d,
                created: rng.after(T0, SPAN_SECS),
                ip: format!("10.{}.{}.{}", rng.below(256), rng.below(256), rng.below(256)),
                browser: BROWSERS[rng.below(BROWSERS.len())],
                speaks: if i % 2 == 0 { vec!["en"] } else { vec!["en", "de"] },
                city: rng.below(CITIES),
            });
            // The counts are fixed by the id, the targets drawn: both tenants
            // mint the same relationship ids.
            if i % 3 != 2 {
                study.push((i, rng.below(UNIVERSITIES), 2000 + rng.below(15) as i64));
            }
            if i % 2 == 0 {
                work.push((i, rng.below(COMPANIES), 2005 + rng.below(15) as i64));
            }
            for t in rng.distinct(INTERESTS_PER_PERSON, TAGS) {
                interests.push((i, t));
            }
        }
        let mut knows = Vec::with_capacity(persons * flavour.hops.len());
        for i in 0..persons {
            for h in flavour.hops {
                knows.push((i, (i + h) % persons, rng.after(T0, SPAN_SECS)));
            }
        }

        let n_forums = persons / 2;
        let mut forums = Vec::with_capacity(n_forums);
        for f in 0..n_forums {
            let created = rng.after(T0, SPAN_SECS / 2);
            forums.push(Forum {
                title: format!("{tag} forum {f}"),
                created,
                moderator: rng.below(persons),
                members: rng
                    .distinct(MEMBERS_PER_FORUM, persons)
                    .into_iter()
                    .map(|p| (p, created + 1000 * (1 + rng.below(SPAN_SECS as usize / 2) as i64)))
                    .collect(),
                tags: rng.distinct(2, TAGS),
            });
        }
        // Posts first, then comments, in one id space.
        let n_posts = n_forums * POSTS_PER_FORUM;
        let mut messages = Vec::with_capacity(n_posts * (1 + COMMENTS_PER_POST));
        for p in 0..n_posts {
            let forum = p / POSTS_PER_FORUM;
            let members = &forums[forum].members;
            let content = (p % 2 == 0).then(|| format!("{tag} post {p} on the network"));
            messages.push(Message {
                post: true,
                created: rng.after(forums[forum].created, SPAN_SECS / 4),
                ip: format!("10.{}.{}.{}", rng.below(256), rng.below(256), rng.below(256)),
                browser: BROWSERS[rng.below(BROWSERS.len())],
                length: content.as_ref().map_or(0, |c| c.len() as i64),
                image: content.is_none().then(|| format!("{tag}-photo{p}.jpg")),
                content,
                language: Some(if rng.below(2) == 0 { "en" } else { "de" }),
                creator: members[rng.below(members.len())].0,
                country: rng.below(COUNTRIES),
                tags: rng.distinct(1 + p % 2, TAGS),
                reply_of: None,
                forum: Some(forum),
            });
        }
        for p in 0..n_posts {
            let members = forums[p / POSTS_PER_FORUM].members.clone();
            let mut thread = vec![p];
            for _ in 0..COMMENTS_PER_POST {
                let id = messages.len();
                let parent = thread[rng.below(thread.len())];
                let content = format!("{tag} reply {id}");
                messages.push(Message {
                    post: false,
                    created: rng.after(messages[parent].created, SPAN_SECS / 8),
                    ip: format!("10.{}.{}.{}", rng.below(256), rng.below(256), rng.below(256)),
                    browser: BROWSERS[rng.below(BROWSERS.len())],
                    length: content.len() as i64,
                    content: Some(content),
                    image: None,
                    language: None,
                    creator: members[rng.below(members.len())].0,
                    country: rng.below(COUNTRIES),
                    tags: rng.distinct(id % 2, TAGS),
                    reply_of: Some(parent),
                    forum: None,
                });
                thread.push(id);
            }
        }
        let mut likes = Vec::with_capacity(persons * LIKES_PER_PERSON);
        for i in 0..persons {
            for m in rng.distinct(LIKES_PER_PERSON, messages.len()) {
                let when = rng.after(messages[m].created, SPAN_SECS / 8);
                likes.push((i, m, when));
            }
        }
        Social {
            flavour,
            country_continent,
            city_country,
            class_parent,
            tag_class,
            university_city,
            company_country,
            persons: people,
            knows,
            study,
            work,
            interests,
            forums,
            messages,
            likes,
        }
    }

    /// The property this tenant mints first.
    pub fn first_property(&self) -> &'static str {
        if self.flavour.reversed { PROPERTIES[PROPERTIES.len() - 1] } else { PROPERTIES[0] }
    }

    /// The statements that build the network, in order: each one a step, so
    /// two tenants' builds can interleave on one store.
    pub fn build(&self) -> Vec<String> {
        let tag = self.flavour.tag;
        let mut out = Vec::new();
        // Property names minted one at a time, in this tenant's order, by
        // nodes deleted again at once.
        let mut order = PROPERTIES.to_vec();
        if self.flavour.reversed {
            order.reverse();
        }
        for p in order {
            out.push(format!("CREATE (:Seed {{{p}: 0}})"));
        }
        out.push("MATCH (s:Seed) DELETE s".to_string());
        for (name, label, prop) in [
            ("snb_person_id", "Person", "id"),
            ("snb_message_id", "Message", "id"),
            ("snb_forum_id", "Forum", "id"),
            ("snb_tag_name", "Tag", "name"),
            ("snb_country_name", "Country", "name"),
        ] {
            out.push(format!("CREATE INDEX {name} IF NOT EXISTS FOR (n:{label}) ON (n.{prop})"));
        }
        let place = |labels: &str, kind: &str, word: &str, n: usize| {
            unwind(
                (0..n).map(|i| format!("[{i}, {}]", s(&format!("{tag}-{word}{i}")))).collect(),
                &format!(
                    "CREATE (:Place:{labels} {{id: r[0], name: r[1], url: 'http://{tag}.example/' + r[1], type: '{kind}'}})"
                ),
            )
        };
        out.push(place("Continent", "continent", "Area", CONTINENTS));
        out.push(place("Country", "country", "Land", COUNTRIES));
        out.push(place("City", "city", "Town", CITIES));
        out.push(unwind(
            (0..CLASSES).map(|i| format!("[{i}, {}]", s(&format!("{tag}-Kind{i}")))).collect(),
            &format!("CREATE (:TagClass {{id: r[0], name: r[1], url: 'http://{tag}.example/' + r[1]}})"),
        ));
        out.push(unwind(
            (0..TAGS).map(|i| format!("[{i}, {}]", s(&format!("{tag}-Topic{i}")))).collect(),
            &format!("CREATE (:Tag {{id: r[0], name: r[1], url: 'http://{tag}.example/' + r[1]}})"),
        ));
        let org = |label: &str, kind: &str, word: &str, n: usize| {
            unwind(
                (0..n).map(|i| format!("[{i}, {}]", s(&format!("{tag}-{word}{i}")))).collect(),
                &format!("CREATE (:Organisation:{label} {{id: r[0], name: r[1], type: '{kind}'}})"),
            )
        };
        out.push(org("University", "university", "Uni", UNIVERSITIES));
        out.push(org("Company", "company", "Firm", COMPANIES));
        out.push(unwind(
            self.persons
                .iter()
                .enumerate()
                .map(|(i, p)| {
                    format!(
                        "[{i}, {}, {}, {}, {}, {}, {}, {}, {}, [{}]]",
                        s(&p.first),
                        s(&p.last),
                        s(p.gender),
                        p.birthday,
                        p.created,
                        s(&p.ip),
                        s(p.browser),
                        s(&p.email),
                        p.speaks.iter().map(|l| s(l)).collect::<Vec<_>>().join(", ")
                    )
                })
                .collect(),
            "CREATE (:Person {id: r[0], firstName: r[1], lastName: r[2], gender: r[3], birthday: r[4], \
             creationDate: r[5], locationIP: r[6], browserUsed: r[7], email: r[8], speaks: r[9]})",
        ));
        out.push(unwind(
            self.forums
                .iter()
                .enumerate()
                .map(|(i, f)| format!("[{i}, {}, {}]", s(&f.title), f.created))
                .collect(),
            "CREATE (:Forum {id: r[0], title: r[1], creationDate: r[2]})",
        ));
        let message = |m: &Message, i: usize| {
            format!(
                "[{i}, {}, {}, {}, {}, {}, {}, {}]",
                m.created,
                s(&m.ip),
                s(m.browser),
                opt(&m.content),
                opt(&m.image),
                m.length,
                m.language.map_or_else(|| "null".to_string(), s)
            )
        };
        let (posts, comments): (Vec<_>, Vec<_>) = self.messages.iter().enumerate().partition(|(_, m)| m.post);
        out.push(unwind(
            posts.iter().map(|(i, m)| message(m, *i)).collect(),
            "CREATE (:Message:Post {id: r[0], creationDate: r[1], locationIP: r[2], browserUsed: r[3], \
             content: r[4], imageFile: r[5], length: r[6], language: r[7]})",
        ));
        out.push(unwind(
            comments.iter().map(|(i, m)| message(m, *i)).collect(),
            "CREATE (:Message:Comment {id: r[0], creationDate: r[1], locationIP: r[2], browserUsed: r[3], \
             content: r[4], length: r[6]})",
        ));

        type Rows = Vec<(usize, usize, Option<i64>)>;
        let plain = |v: &[(usize, usize)]| -> Rows { v.iter().map(|&(a, b)| (a, b, None)).collect() };
        let dated = |v: &[(usize, usize, i64)]| -> Rows { v.iter().map(|&(a, b, w)| (a, b, Some(w))).collect() };
        let indexed = |v: &[usize]| v.iter().enumerate().map(|(i, &b)| (i, b)).collect::<Vec<_>>();
        out.push(edges("Country", "IS_PART_OF", "Continent", None, plain(&indexed(&self.country_continent))));
        out.push(edges("City", "IS_PART_OF", "Country", None, plain(&indexed(&self.city_country))));
        let parents: Vec<(usize, usize)> =
            self.class_parent.iter().enumerate().filter_map(|(i, p)| p.map(|p| (i, p))).collect();
        out.push(edges("TagClass", "IS_SUBCLASS_OF", "TagClass", None, plain(&parents)));
        out.push(edges("Tag", "HAS_TYPE", "TagClass", None, plain(&indexed(&self.tag_class))));
        out.push(edges("University", "IS_LOCATED_IN", "City", None, plain(&indexed(&self.university_city))));
        out.push(edges("Company", "IS_LOCATED_IN", "Country", None, plain(&indexed(&self.company_country))));
        let lives: Vec<(usize, usize)> = self.persons.iter().enumerate().map(|(i, p)| (i, p.city)).collect();
        out.push(edges("Person", "IS_LOCATED_IN", "City", None, plain(&lives)));
        out.push(edges("Person", "STUDY_AT", "University", Some("classYear"), dated(&self.study)));
        out.push(edges("Person", "WORK_AT", "Company", Some("workFrom"), dated(&self.work)));
        out.push(edges("Person", "HAS_INTEREST", "Tag", None, plain(&self.interests)));
        out.push(edges("Person", "KNOWS", "Person", Some("creationDate"), dated(&self.knows)));
        let moderators: Vec<(usize, usize)> = self.forums.iter().enumerate().map(|(i, f)| (i, f.moderator)).collect();
        out.push(edges("Forum", "HAS_MODERATOR", "Person", None, plain(&moderators)));
        let members: Vec<(usize, usize, i64)> = self
            .forums
            .iter()
            .enumerate()
            .flat_map(|(i, f)| f.members.iter().map(move |&(p, at)| (i, p, at)))
            .collect();
        out.push(edges("Forum", "HAS_MEMBER", "Person", Some("joinDate"), dated(&members)));
        let forum_tags: Vec<(usize, usize)> =
            self.forums.iter().enumerate().flat_map(|(i, f)| f.tags.iter().map(move |&t| (i, t))).collect();
        out.push(edges("Forum", "HAS_TAG", "Tag", None, plain(&forum_tags)));
        let held: Vec<(usize, usize)> =
            self.messages.iter().enumerate().filter_map(|(i, m)| m.forum.map(|f| (f, i))).collect();
        out.push(edges("Forum", "CONTAINER_OF", "Post", None, plain(&held)));
        let creators: Vec<(usize, usize)> = self.messages.iter().enumerate().map(|(i, m)| (i, m.creator)).collect();
        out.push(edges("Message", "HAS_CREATOR", "Person", None, plain(&creators)));
        let located: Vec<(usize, usize)> = self.messages.iter().enumerate().map(|(i, m)| (i, m.country)).collect();
        out.push(edges("Message", "IS_LOCATED_IN", "Country", None, plain(&located)));
        let tagged: Vec<(usize, usize)> =
            self.messages.iter().enumerate().flat_map(|(i, m)| m.tags.iter().map(move |&t| (i, t))).collect();
        out.push(edges("Message", "HAS_TAG", "Tag", None, plain(&tagged)));
        let replies: Vec<(usize, usize)> =
            self.messages.iter().enumerate().filter_map(|(i, m)| m.reply_of.map(|p| (i, p))).collect();
        out.push(edges("Comment", "REPLY_OF", "Message", None, plain(&replies)));
        out.push(edges("Person", "LIKES", "Message", Some("creationDate"), dated(&self.likes)));
        out.push(own_names(tag));
        out
    }

    /// A write that moves some of this tenant's answers: a new friend of the
    /// person the statements are bound to.
    pub fn late_write(&self) -> String {
        let tag = self.flavour.tag;
        format!(
            "MATCH (p:Person {{id: {}}}) CREATE (p)-[:KNOWS {{creationDate: {}}}]->(:Person {{id: {}, \
             firstName: '{tag}-Late', lastName: '{tag}-Late', creationDate: {}}})",
            self.person(),
            T0 + 1000,
            self.persons.len(),
            T0 + 1000
        )
    }

    /// The undirected KNOWS neighbourhood of every person.
    fn friends(&self) -> Vec<BTreeSet<usize>> {
        let mut adj = vec![BTreeSet::new(); self.persons.len()];
        for &(a, b, _) in &self.knows {
            adj[a].insert(b);
            adj[b].insert(a);
        }
        adj
    }

    /// Every person's KNOWS distance from `from`.
    fn distances(&self, from: usize) -> Vec<Option<usize>> {
        let adj = self.friends();
        let mut dist = vec![None; adj.len()];
        dist[from] = Some(0);
        let mut queue = VecDeque::from([from]);
        while let Some(p) = queue.pop_front() {
            for &q in &adj[p] {
                if dist[q].is_none() {
                    dist[q] = dist[p].map(|d| d + 1);
                    queue.push_back(q);
                }
            }
        }
        dist
    }

    /// The person the statements start from: one whose messages are liked
    /// and replied to, with the most friends.
    fn person(&self) -> usize {
        let adj = self.friends();
        let liked: BTreeSet<usize> = self.likes.iter().map(|&(_, m, _)| self.messages[m].creator).collect();
        let replied: BTreeSet<usize> =
            self.messages.iter().filter_map(|m| m.reply_of.map(|p| self.messages[p].creator)).collect();
        (0..self.persons.len())
            .max_by_key(|&p| {
                (
                    usize::from(liked.contains(&p)) + usize::from(replied.contains(&p)),
                    adj[p].len(),
                    std::cmp::Reverse(p),
                )
            })
            .expect("persons")
    }

    /// The persons one or two KNOWS hops from `p`, `p` aside, in id order.
    fn circle(&self, p: usize) -> Vec<usize> {
        let dist = self.distances(p);
        (0..dist.len()).filter(|&q| matches!(dist[q], Some(1 | 2))).collect()
    }

    fn dates(&self) -> (i64, i64) {
        let lo = self.messages.iter().map(|m| m.created).min().expect("messages");
        let hi = self.messages.iter().map(|m| m.created).max().expect("messages");
        (lo, hi)
    }

    /// The parameters statement `query` is bound with, every one derived from
    /// the network itself — values that match something, never invented.
    fn parameters(&self, query: &str) -> BTreeMap<&'static str, String> {
        let p = self.person();
        let dist = self.distances(p);
        let circle = self.circle(p);
        let (lo, hi) = self.dates();
        let mut created: Vec<i64> = self.messages.iter().map(|m| m.created).collect();
        created.sort_unstable();
        let mut joined: Vec<i64> = self.forums.iter().flat_map(|f| f.members.iter().map(|m| m.1)).collect();
        joined.sort_unstable();
        let at_distance = |d: usize| (0..dist.len()).find(|&q| dist[q] == Some(d));
        let far = (0..dist.len()).filter(|&q| dist[q].is_some()).max_by_key(|&q| (dist[q], std::cmp::Reverse(q)));
        let message = (0..self.messages.len())
            .find(|&m| self.messages[m].post && self.messages.iter().any(|c| c.reply_of == Some(m)))
            .expect("a post with a reply");

        let mut out: BTreeMap<&'static str, String> = BTreeMap::new();
        out.insert("personId", p.to_string());
        out.insert("messageId", message.to_string());
        let named = at_distance(2).or_else(|| at_distance(3)).or_else(|| at_distance(1)).expect("a friend");
        out.insert("firstName", self.persons[named].first.clone());
        out.insert("maxDate", created[created.len() / 2].to_string());
        out.insert("minDate", joined[joined.len() / 2].to_string());
        // IC3: two countries a friend within two hops, living in neither,
        // wrote from both, over every date.
        let (x, y) = (0..COUNTRIES)
            .flat_map(|x| (x + 1..COUNTRIES).map(move |y| (x, y)))
            .find(|&(x, y)| {
                circle.iter().any(|&f| {
                    let home = self.city_country[self.persons[f].city];
                    let wrote = |c: usize| self.messages.iter().any(|m| m.creator == f && m.country == c);
                    home != x && home != y && wrote(x) && wrote(y)
                })
            })
            .unwrap_or((0, 1));
        out.insert("countryXName", format!("{}-Land{x}", self.flavour.tag));
        out.insert("countryYName", format!("{}-Land{y}", self.flavour.tag));
        // IC4: a window that opens at the first post under the tag friends
        // took up last, so that tag at least is new in it.
        let friends = &self.friends()[p];
        let mut first_seen: BTreeMap<usize, i64> = BTreeMap::new();
        for m in self.messages.iter().filter(|m| m.post && friends.contains(&m.creator)) {
            for &t in &m.tags {
                let e = first_seen.entry(t).or_insert(m.created);
                *e = (*e).min(m.created);
            }
        }
        let newest = first_seen.values().copied().max().unwrap_or(lo);
        let (start, end) = if query == "IC4" { (newest, hi + 1) } else { (lo, hi + 1) };
        out.insert("startDate", start.to_string());
        out.insert("endDate", end.to_string());
        // IC6: a tag on a friend's post that carries another tag.
        let shared = self
            .messages
            .iter()
            .find(|m| m.post && m.tags.len() > 1 && circle.contains(&m.creator))
            .map_or(0, |m| m.tags[0]);
        out.insert("tagName", format!("{}-Topic{shared}", self.flavour.tag));
        // IC10: the birthday month that takes in a friend of a friend.
        let fof = at_distance(2).expect("a friend of a friend");
        let (m, d) = (self.persons[fof].month, self.persons[fof].day);
        let month = if d >= 21 { m } else if m == 1 { 12 } else { m - 1 };
        out.insert("month", month.to_string());
        // IC11: the country of a company a friend within two hops works at,
        // and the year after they began there.
        let (_, company, from) = self
            .work
            .iter()
            .find(|w| circle.contains(&w.0))
            .copied()
            .unwrap_or((0, 0, 2005));
        out.insert(
            "countryName",
            format!("{}-Land{}", self.flavour.tag, self.company_country[company]),
        );
        out.insert("workFromYear", (from + 1).to_string());
        // IC12: the root class, which every tag's class reaches.
        out.insert("tagClassName", format!("{}-Kind0", self.flavour.tag));
        out.insert("person1Id", p.to_string());
        out.insert("person2Id", far.expect("a reachable person").to_string());
        // A string parameter's quotes are written in the catalogue's text, so
        // its value goes in bare, and one holding a quote would make the
        // statement another one.
        for v in out.values() {
            assert!(!v.contains(['\'', '\\']), "a parameter value holds a quote: {v}");
        }
        out
    }

    /// Every LSQB statement, and every SNB Interactive read bound from this
    /// network: those whose parameters it can bind. A statement left with a
    /// placeholder is not returned, so a caller counting what ran sees it.
    pub fn statements(&self) -> Vec<Bound> {
        let mut out = Vec::new();
        let lsqb = from_json(LSQB).expect("the LSQB catalogue parses");
        let Value::Map(queries) = at(&lsqb, &["lsqb", "queries"]) else {
            panic!("lsqb.queries is not a map")
        };
        for (name, q) in queries {
            out.push(Bound {
                name: format!("lsqb {name}"),
                text: text(at(q, &["cypher", "text"])).to_string(),
            });
        }
        let snb = from_json(SNB).expect("the SNB Interactive catalogue parses");
        let Value::Map(queries) = at(&snb, &["queries"]) else {
            panic!("queries is not a map")
        };
        // In the catalogue's own order: IS1-IS7, then IC1-IC14.
        let mut names: Vec<&String> = queries.keys().collect();
        names.sort_by_key(|n| (!n.starts_with("IS"), n[2..].parse::<u32>().unwrap_or(0)));
        for name in names {
            let rendered = render(text(at(&queries[name], &["cypher", "text"])), &self.parameters(name));
            if !rendered.contains("${") {
                out.push(Bound {
                    name: format!("snb {name}"),
                    text: rendered,
                });
            }
        }
        out
    }

    /// How many statements the two catalogues hold: what a run that bound
    /// every one of them ran.
    pub fn catalogued() -> usize {
        let lsqb = from_json(LSQB).expect("the LSQB catalogue parses");
        let snb = from_json(SNB).expect("the SNB Interactive catalogue parses");
        let len = |v: &Value| match v {
            Value::Map(m) => m.len(),
            other => panic!("not a map: {other:?}"),
        };
        len(at(&lsqb, &["lsqb", "queries"])) + len(at(&snb, &["queries"]))
    }
}

// ── The hand-written corpus ─────────────────────────────────────────────────

/// What distinguishes the two tenants' hand-written networks. Same shape of
/// build, different values, a different first-minted property, and a
/// different graph topology.
#[derive(Clone, Copy, Debug)]
pub struct Hand {
    /// Prefix of every name, so answers are visibly the tenant's own.
    pub tag: &'static str,
    /// The property minted first — the lever that makes tokens collide.
    pub first: &'static str,
    /// Age multiplier: a different value distribution.
    pub mul: i64,
    /// KNOWS offset: a different topology.
    pub hop: i64,
    /// A word only this tenant's posts contain, the first of each.
    pub word: &'static str,
}

/// The first tenant's network, which mints `name` first.
pub const HAND_A: Hand = Hand {
    tag: "a",
    first: "name",
    mul: 1,
    hop: 1,
    word: "quasar",
};

/// The second tenant's, which mints `age` first: its `age` and the first
/// tenant's `name` share a token number.
pub const HAND_B: Hand = Hand {
    tag: "b",
    first: "age",
    mul: 7,
    hop: 3,
    word: "nebula",
};

/// The schema names of five bytes or more both hand-written networks write,
/// as [`SCHEMA_NAMES`] are the benchmark network's. The shorter ones — the
/// labels `City` and `Post`, the properties `name`, `age` and `body` — are
/// left out for the same reason.
const HAND_SCHEMA_NAMES: [&str; 4] = ["Person", "KNOWS", "DAMS", "WROTE"];

impl Hand {
    /// The statements that build the network, in order: each one a step, so
    /// two tenants' builds can interleave on one store. The first mints the
    /// tenant's first property; the last its own names ([`own_names`]).
    pub fn build(&self) -> Vec<String> {
        let Hand {
            tag,
            first,
            mul,
            hop,
            word,
        } = *self;
        let seed = if first == "name" {
            format!("{{name: '{tag}-seed'}}")
        } else {
            "{age: 99}".to_string()
        };
        vec![
            format!("CREATE (:Person {seed})"),
            "CREATE INDEX person_name IF NOT EXISTS FOR (n:Person) ON (n.name)".to_string(),
            "CREATE INDEX person_age IF NOT EXISTS FOR (n:Person) ON (n.age)".to_string(),
            format!(
                "UNWIND range(0, 119) AS i \
                 CREATE (:Person {{name: '{tag}-' + toString(i), age: (i * {mul}) % 50}})"
            ),
            format!("UNWIND range(0, 4) AS i CREATE (:City {{name: '{tag}-city-' + toString(i)}})"),
            format!(
                "MATCH (p:Person) WHERE p.age IS NOT NULL AND p.name IS NOT NULL \
                 MATCH (c:City {{name: '{tag}-city-' + toString(p.age % 5)}}) \
                 CREATE (p)-[:DAMS]->(c)"
            ),
            format!(
                "MATCH (p:Person), (q:Person) \
                 WHERE p.age IS NOT NULL AND q.age IS NOT NULL AND p.name IS NOT NULL \
                   AND q.name IS NOT NULL AND (p.age + {hop}) % 50 = q.age AND p <> q \
                 CREATE (p)-[:KNOWS]->(q)"
            ),
            format!(
                "MATCH (p:Person) WHERE p.age % 4 = 0 AND p.name IS NOT NULL \
                 CREATE (p)-[:WROTE]->(:Post {{body: '{word} engine note ' + toString(p.age)}})"
            ),
            "CREATE FULLTEXT INDEX posts FOR (d:Post) ON EACH [d.body]".to_string(),
            own_names(tag),
        ]
    }

    /// A write that moves some of this tenant's answers: a person of an age
    /// the battery asks for.
    pub fn late_write(&self) -> String {
        format!("CREATE (:Person {{name: '{}-late', age: 7}})", self.tag)
    }

    /// The schema names of five bytes or more the build writes: those both
    /// networks write, and the label, type and property this tenant alone
    /// has ([`own_schema_names`]).
    pub fn schema_names(&self) -> Vec<String> {
        HAND_SCHEMA_NAMES
            .iter()
            .map(|n| (*n).to_string())
            .chain(own_schema_names(self.tag))
            .collect()
    }
}

/// The hand-written battery. The same text runs in both tenants; the answers
/// differ by tenant, and must not differ from each tenant's answers alone.
/// One statement answers nothing in one tenant by design: `p.age IS NULL`
/// counts the first tenant's seed, which has a name and no age, and nothing
/// in the second, whose seed has an age and no name.
pub const HAND_BATTERY: &[&str] = &[
    "MATCH (p:Person) RETURN count(p) AS n",
    "MATCH (p:Person) WHERE p.age = 7 RETURN p.name AS name ORDER BY name",
    "MATCH (p:Person {age: 21}) RETURN p.name AS name ORDER BY name",
    "MATCH (p:Person) WHERE p.age >= 10 AND p.age < 20 RETURN p.name AS name ORDER BY name",
    "MATCH (p:Person) WHERE p.name = 'a-7' OR p.name = 'b-7' RETURN p.age AS age",
    "MATCH (p:Person) WHERE p.name STARTS WITH 'a-1' OR p.name STARTS WITH 'b-1' RETURN count(p) AS n",
    "MATCH (p:Person) WHERE p.name CONTAINS '-2' RETURN p.name AS name ORDER BY name",
    "MATCH (p:Person) WHERE p.name ENDS WITH '9' RETURN count(p) AS n",
    "MATCH (p:Person) WHERE p.age IS NULL RETURN count(p) AS n",
    "MATCH (p:Person)-[:KNOWS]->(q:Person) RETURN p.name AS a, q.name AS b ORDER BY a, b LIMIT 60",
    "MATCH (p:Person)-[:KNOWS]->()-[:KNOWS]->(r) RETURN count(r) AS n",
    "MATCH (p:Person {age: 3})-[:KNOWS*1..3]->(q) RETURN count(DISTINCT q) AS n",
    "MATCH (a:Person {age: 1}), (b:Person {age: 5}) \
     MATCH p = shortestPath((a)-[:KNOWS*]->(b)) \
     RETURN a.name AS a, b.name AS b, length(p) AS len ORDER BY a, b LIMIT 20",
    "MATCH (p:Person)-[:DAMS]->(c:City) \
     RETURN c.name AS city, count(p) AS n, sum(p.age) AS s ORDER BY city",
    "MATCH (p:Person) WHERE p.name IS NOT NULL OPTIONAL MATCH (p)-[:WROTE]->(x:Post) \
     RETURN p.name AS name, count(x) AS posts ORDER BY name LIMIT 40",
    "MATCH (p:Person) RETURN DISTINCT p.age AS age ORDER BY age DESC SKIP 2 LIMIT 10",
    "MATCH (p:Person) WHERE id(p) < 6 RETURN id(p) AS id, p.name AS name ORDER BY id",
    "MATCH (p:Person) WHERE p.age = 5 RETURN properties(p) AS props ORDER BY p.name",
    "MATCH (p:Person)<-[:KNOWS]-(q) WITH p, count(q) AS indeg \
     RETURN indeg, count(p) AS n ORDER BY indeg",
    "CALL db.index.fulltext.queryNodes('posts', 'engine') YIELD node \
     RETURN count(node) AS n",
    "CALL db.index.fulltext.queryNodes('posts', 'quasar nebula') YIELD node \
     RETURN node.body AS body ORDER BY body LIMIT 10",
    "CALL engram.algo.wcc.stream({nodeLabels: ['Person'], relationshipTypes: ['KNOWS']}) \
     YIELD nodeId, componentId RETURN count(DISTINCT componentId) AS components",
    "CALL engram.algo.pagerank.stream({nodeLabels: ['Person'], relationshipTypes: ['KNOWS']}) \
     YIELD nodeId, score RETURN nodeId, score ORDER BY nodeId LIMIT 25",
];
