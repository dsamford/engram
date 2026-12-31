#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! `embedown` — the built-in embedder and the search beside it, MEASURED: our
//! vectors, the time of a text, how many of the nearest the index finds, and the
//! memory. It judges nothing; what it writes is read by whoever compares it.
//!
//! ```text
//! embedown vectors MODEL TEXTS OUT.f32 THREADS          a vector for each text
//! embedown time MODEL TEXTS                             seconds a text of 16, 128 and 512 words, of the first text's words
//! embedown ping ADDR
//! embedown load DOOR PIECES.f32                         a node for each piece, and an index over them
//! embedown search DOOR PIECES.f32 ASKED.f32 TEXTS       ten nearest of each question, by every way of looking
//! embedown memory DOOR TEXTS SECONDS                    memory as the model is used and SECONDS after; 0: at the start alone
//! embedown same MODEL DOOR TEXTS                         whether the door gives the same vectors, to the last bit
//! ```
//!
//! MODEL is a folder with one of the models `engram-embed` knows. DOOR is
//! `bolt:ADDR:PID`, a server whose built-in embedder has that model and which is
//! the process PID, or `lib:MODEL:DIR`, this process with a paged store in DIR
//! (`lib::DIR`: with no model). TEXTS is, for each text, its length in bytes (32
//! bits, the lowest first) and its bytes. A `.f32` file is 32-bit floats, the
//! lowest byte first. What was measured is printed as one line of JSON a figure.
//!
//! A text longer than the model takes is cut here as the makers' library cuts it,
//! to the first 511 words and the mark of the end. The engine does not cut: it
//! refuses such a text.
//!
//! The nearest are reckoned here, in 64 bits, from the vectors as they are
//! loaded, and never by the engine.

// The allocator the server runs on, as every binary here has it.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use engram::{Database, Options, Param, Params, Session};
use engram_bolt::client::Client;
use engram_cypher::Value;
use engram_embed::known::NAMES;
use engram_embed::{Files, KNOWN, Model, Tokens};

/// How many numbers a vector has, of both models that are known.
const WIDTH: usize = 384;
/// The most words of a text.
const LONGEST: usize = 512;
/// How many of the nearest are asked for.
const K: usize = 10;
/// The library's block cache.
const CACHE: usize = 1 << 30;

type Res<T> = Result<T, String>;

fn bytes(path: &str) -> Res<Vec<u8>> {
    std::fs::read(path).map_err(|e| format!("{path}: {e}"))
}

fn floats(path: &str) -> Res<Vec<Vec<f32>>> {
    let b = bytes(path)?;
    if b.is_empty() || b.len() % (WIDTH * 4) != 0 {
        return Err(format!("{path} does not hold vectors of {WIDTH} numbers"));
    }
    let all: Vec<f32> = b.chunks_exact(4).map(|b| f32::from_le_bytes([b[0], b[1], b[2], b[3]])).collect();
    Ok(all.chunks_exact(WIDTH).map(<[f32]>::to_vec).collect())
}

fn texts(path: &str) -> Res<Vec<String>> {
    let b = bytes(path)?;
    let (mut at, mut out) = (0usize, Vec::new());
    while at < b.len() {
        let head = b.get(at..at + 4).ok_or("a text's length is cut short")?;
        let n = u32::from_le_bytes([head[0], head[1], head[2], head[3]]) as usize;
        let text = b.get(at + 4..at + 4 + n).ok_or("a text is cut short")?;
        out.push(String::from_utf8(text.to_vec()).map_err(|e| format!("text {}: {e}", out.len()))?);
        at += 4 + n;
    }
    if out.is_empty() { Err(format!("{path} holds no text")) } else { Ok(out) }
}

/// The model of the folder `dir`: its files held to their sums and checked as a
/// server does it, and then read once more for this program.
fn model(dir: &str) -> Res<Model> {
    drop(engram_server::built_in::BuiltIn::open(Path::new(dir), false, None)?);
    let read = |name: &str| std::fs::read(Path::new(dir).join(name)).map_err(|e| format!("{dir}/{name}: {e}"));
    let files = Files {
        config: read(NAMES[0])?,
        words: read(NAMES[1])?,
        weights: read(NAMES[2])?,
        pooling: None,
    };
    let known = KNOWN.iter().find(|k| k.files[2].bytes == files.weights.len() as u64).ok_or("no model that is known")?;
    Model::of(Some(known), files, None).map_err(|e| e.to_string())
}

/// The words of `text`, and whether some were left out.
fn cut(m: &Model, text: &str) -> Res<(Vec<u32>, bool)> {
    let all = match m.tokens(text, usize::MAX) {
        Tokens::All(all) => all,
        // Longer than the model takes at all: its beginning has the first 511.
        Tokens::TooMany => {
            let to = text.char_indices().map(|(i, _)| i).take_while(|i| *i <= 16 << 10).last().unwrap_or(0);
            match m.tokens(&text[..to], usize::MAX) {
                Tokens::All(all) if all.len() > LONGEST => all,
                _ => return Err("a text cannot be cut to 512 words".to_string()),
            }
        }
    };
    if all.len() <= LONGEST {
        return Ok((all, false));
    }
    Ok((all[..LONGEST - 1].iter().chain(all.last()).copied().collect(), true))
}

/// What one worker made: each text's place and vector, and how many texts were cut.
type Part = (Vec<(usize, Vec<f32>)>, usize);

fn vectors(dir: &str, from: &str, to: &str, threads: usize) -> Res<()> {
    let m = model(dir)?;
    let texts = texts(from)?;
    let next = AtomicUsize::new(0);
    let began = Instant::now();
    let parts: Vec<Res<Part>> = std::thread::scope(|s| {
        let workers: Vec<_> = (0..threads.max(1))
            .map(|_| {
                s.spawn(|| {
                    let (mut mine, mut were_cut) = (Vec::new(), 0);
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(text) = texts.get(i) else { return Ok((mine, were_cut)) };
                        let (words, was_cut) = cut(&m, text)?;
                        were_cut += usize::from(was_cut);
                        mine.push((i, m.vector(&words, &|| false).map_err(|_| "stopped".to_string())?));
                    }
                })
            })
            .collect();
        workers.into_iter().map(|w| w.join().map_err(|_| "a worker panicked".to_string()).and_then(|r| r)).collect()
    });
    let took = began.elapsed().as_secs_f64();
    let (mut all, mut were_cut) = (Vec::with_capacity(texts.len()), 0);
    for p in parts {
        let (mine, n) = p?;
        all.extend(mine);
        were_cut += n;
    }
    all.sort_by_key(|v| v.0);
    let out: Vec<u8> = all.iter().flat_map(|(_, v)| v.iter().flat_map(|x| x.to_le_bytes())).collect();
    std::fs::write(to, out).map_err(|e| format!("{to}: {e}"))?;
    println!("{{\"what\": \"vectors\", \"texts\": {}, \"cut\": {were_cut}, \"threads\": {threads}, \"seconds\": {took}}}", texts.len());
    Ok(())
}

/// The value `of` hundredths of `sorted` are at or under.
fn at(sorted: &[f64], of: f64) -> f64 {
    sorted[((sorted.len() as f64 * of).ceil() as usize).clamp(1, sorted.len()) - 1]
}

fn spread(mut took: Vec<f64>) -> String {
    took.sort_by(f64::total_cmp);
    format!("\"times\": {}, \"median\": {}, \"p99\": {}", took.len(), at(&took, 0.5), at(&took, 0.99))
}

/// The words the makers' library was timed with: the first and the last of one
/// long text's.
fn time(dir: &str, from: &str) -> Res<()> {
    let m = model(dir)?;
    let texts = texts(from)?;
    let Tokens::All(long) = m.tokens(&texts[0], usize::MAX) else { return Err("the text is too long".to_string()) };
    for (n, times) in [(16, 200), (128, 60), (512, 20)] {
        if long.len() < n {
            return Err(format!("the text has {} words, {n} are wanted", long.len()));
        }
        let words: Vec<u32> = long[..n - 1].iter().chain(long.last()).copied().collect();
        let mut took = Vec::new();
        for i in 0..times + 5 {
            let began = Instant::now();
            std::hint::black_box(m.vector(&words, &|| false).map_err(|_| "stopped")?);
            if i >= 5 {
                took.push(began.elapsed().as_secs_f64());
            }
        }
        println!("{{\"what\": \"time\", \"words\": {n}, {}}}", spread(took));
    }
    let question = "Who repaired the ladder at the old mill last winter?";
    let began = Instant::now();
    for _ in 0..200 {
        std::hint::black_box(m.tokens(question, LONGEST));
    }
    println!("{{\"what\": \"splitting a question\", \"seconds\": {}}}", began.elapsed().as_secs_f64() / 200.0);
    Ok(())
}

/// A parameter, for either door.
#[derive(Clone)]
enum P {
    Int(i64),
    Str(String),
    Floats(Vec<f32>),
    /// Rows of a number `n` and a vector `v`.
    Rows(Vec<(i64, Vec<f32>)>),
}

impl P {
    fn param(self) -> Param {
        let list = |v: &[f32]| Param::List(v.iter().map(|x| Param::Float(f64::from(*x))).collect());
        match self {
            P::Int(n) => Param::Int(n),
            P::Str(s) => Param::Str(s),
            P::Floats(v) => list(&v),
            P::Rows(r) => Param::List(
                r.iter()
                    .map(|(n, v)| Param::Map(BTreeMap::from([("n".to_string(), Param::Int(*n)), ("v".to_string(), list(v))])))
                    .collect(),
            ),
        }
    }

    fn value(self) -> Value {
        let list = |v: &[f32]| Value::List(v.iter().map(|x| Value::Float(f64::from(*x))).collect::<Vec<_>>().into());
        match self {
            P::Int(n) => Value::Int(n),
            P::Str(s) => Value::Str(s),
            P::Floats(v) => list(&v),
            P::Rows(r) => Value::List(
                r.iter()
                    .map(|(n, v)| Value::Map(BTreeMap::from([("n".to_string(), Value::Int(*n)), ("v".to_string(), list(v))])))
                    .collect::<Vec<_>>()
                    .into(),
            ),
        }
    }
}

/// Where a statement is asked, and whose memory is looked at.
enum Door {
    Bolt { client: Box<Client>, pid: String },
    Lib { session: Box<Session>, db: Database },
}

impl Door {
    fn open(at: &str) -> Res<Door> {
        if let Some(rest) = at.strip_prefix("bolt:") {
            let (addr, pid) = rest.rsplit_once(':').ok_or("bolt:ADDR:PID")?;
            let client = Client::connect(addr).map_err(|e| format!("{addr}: {e}"))?;
            return Ok(Door::Bolt {
                client: Box::new(client),
                pid: pid.to_string(),
            });
        }
        let (dir, store) = at.strip_prefix("lib:").and_then(|r| r.split_once(':')).ok_or("a door is bolt:ADDR:PID or lib:MODEL:DIR")?;
        let mut options = Options::paged(store, CACHE);
        if !dir.is_empty() {
            options = options.embed_builtin(dir).map_err(|e| e.to_string())?;
        }
        let db = Database::open(options).map_err(|e| e.to_string())?;
        let session = Box::new(db.session().map_err(|e| e.to_string())?);
        Ok(Door::Lib { session, db })
    }

    fn name(&self) -> &'static str {
        match self {
            Door::Bolt { .. } => "server over Bolt",
            Door::Lib { .. } => "library",
        }
    }

    /// The whole numbers of the first column.
    fn ask(&mut self, text: &str, with: &[(&str, P)]) -> Res<Vec<i64>> {
        match self {
            Door::Bolt { client, .. } => {
                let params = with.iter().map(|(k, v)| ((*k).to_string(), v.clone().value())).collect();
                let rows = client.query_with(text, params).map_err(|e| format!("`{text}`: {e}"))?;
                rows.into_iter()
                    .map(|v| match v {
                        Value::Int(n) => Ok(n),
                        other => Err(format!("`{text}` answers {other:?}")),
                    })
                    .collect()
            }
            Door::Lib { session, .. } => {
                let params = with.iter().fold(Params::new(), |p, (k, v)| p.with(*k, v.clone().param()));
                let rows = session.run(text, params).map_err(|e| format!("`{text}`: {e}"))?.into_result_set();
                rows.into_rows()
                    .map(|r| r.into_values().first().and_then(engram::Value::as_int).ok_or_else(|| format!("`{text}` answers no whole number")))
                    .collect()
            }
        }
    }

    /// What the process holds now, in KiB: its resident set.
    fn holds(&self) -> Res<u64> {
        let who = match self {
            Door::Bolt { pid, .. } => pid.as_str(),
            Door::Lib { .. } => "self",
        };
        let status = std::fs::read_to_string(format!("/proc/{who}/status")).map_err(|e| format!("/proc/{who}/status: {e}"))?;
        status
            .lines()
            .find_map(|l| l.strip_prefix("VmRSS:"))
            .and_then(|l| l.split_whitespace().next())
            .and_then(|n| n.parse().ok())
            .ok_or_else(|| "no VmRSS".to_string())
    }

    /// A library's database is closed, so that what it wrote is whole.
    fn close(self) -> Res<()> {
        match self {
            Door::Bolt { .. } => Ok(()),
            Door::Lib { session, db } => {
                drop(session);
                db.close().map(drop).map_err(|e| e.to_string())
            }
        }
    }
}

fn load(door: &str, pieces: &str) -> Res<()> {
    let pieces = floats(pieces)?;
    let mut d = Door::open(door)?;
    if d.ask("MATCH (p:Piece) RETURN count(p)", &[])? != [0] {
        return Err("there are pieces already".to_string());
    }
    let began = Instant::now();
    d.ask("CREATE VECTOR INDEX pieces FOR (p:Piece) ON p.v OPTIONS {indexConfig: {`vector.dimensions`: 384}}", &[])?;
    for (i, some) in pieces.chunks(500).enumerate() {
        let rows = some.iter().enumerate().map(|(j, v)| ((i * 500 + j) as i64, v.clone())).collect();
        d.ask("UNWIND $rows AS r CREATE (:Piece {n: r.n, v: r.v})", &[("rows", P::Rows(rows))])?;
    }
    let loaded = began.elapsed().as_secs_f64();
    let began = Instant::now();
    let found = d.ask(SEARCH, &[("k", P::Int(K as i64)), ("q", P::Floats(pieces[0].clone()))])?;
    let built = began.elapsed().as_secs_f64();
    if found.len() != K || !found.contains(&0) {
        return Err(format!("a piece's own nearest are {found:?}"));
    }
    println!(
        "{{\"what\": \"load\", \"door\": \"{}\", \"pieces\": {}, \"seconds\": {loaded}, \"first_search_seconds\": {built}}}",
        d.name(),
        pieces.len()
    );
    d.close()
}

const SEARCH: &str = "CALL engram.vector.search('pieces', $k, $q) YIELD node RETURN node.n";

/// The ten nearest of `q`, by comparing it with every piece in 64 bits.
fn nearest(pieces: &[Vec<f32>], q: &[f32]) -> Vec<i64> {
    let dot = |a: &[f32], b: &[f32]| a.iter().zip(b).map(|(a, b)| f64::from(*a) * f64::from(*b)).sum::<f64>();
    let mut by: Vec<(f64, i64)> = pieces.iter().enumerate().map(|(n, v)| (dot(v, q) / dot(v, v).sqrt(), n as i64)).collect();
    by.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
    by.into_iter().take(K).map(|b| b.1).collect()
}

fn search(door: &str, pieces: &str, asked: &str, from: &str) -> Res<()> {
    let (pieces, asked, texts) = (floats(pieces)?, floats(asked)?, texts(from)?);
    if asked.len() != texts.len() {
        return Err(format!("{} vectors and {} texts of questions", asked.len(), texts.len()));
    }
    let due: Vec<Vec<i64>> = asked.iter().map(|q| nearest(&pieces, q)).collect();
    let mut d = Door::open(door)?;
    let door = d.name();
    if d.ask("MATCH (p:Piece) RETURN count(p)", &[])? != [pieces.len() as i64] {
        return Err("the pieces that are loaded are not these".to_string());
    }
    let began = Instant::now();
    d.ask(SEARCH, &[("k", P::Int(K as i64)), ("q", P::Floats(asked[0].clone()))])?;
    println!("{{\"what\": \"first search after the start\", \"door\": \"{door}\", \"seconds\": {}}}", began.elapsed().as_secs_f64());

    let call = |options: &str| format!("CALL engram.vector.search('pieces', $k, $q, {options}) YIELD node RETURN node.n");
    let mut ways = vec![
        ("by its defaults".to_string(), SEARCH.to_string(), false),
        ("exact".to_string(), call("{exact: true}"), false),
    ];
    for ef in [100, 400, 1600] {
        ways.push((format!("efSearch {ef}"), call(&format!("{{efSearch: {ef}}}")), false));
    }
    ways.push(("embedding alone".to_string(), "RETURN size(toFloatList(ai.text.embed($t, 'builtin')))".to_string(), true));
    ways.push((
        "embedding and searching".to_string(),
        format!("MATCH (p:Piece) SEARCH p IN (VECTOR INDEX pieces FOR ai.text.embed($t, 'builtin') LIMIT {K}) RETURN p.n"),
        true,
    ));
    for (name, text, by_text) in &ways {
        let (mut took, mut right, mut least, mut searched) = (Vec::new(), 0usize, K, true);
        // Twenty first that are not counted.
        for i in (0..asked.len().min(20)).chain(0..asked.len()) {
            let with: Vec<(&str, P)> = if *by_text {
                vec![("t", P::Str(texts[i].clone()))]
            } else {
                vec![("k", P::Int(K as i64)), ("q", P::Floats(asked[i].clone()))]
            };
            let began = Instant::now();
            let found = d.ask(text, &with)?;
            took.push(began.elapsed().as_secs_f64());
            searched = !(*by_text && found == [WIDTH as i64]);
            if took.len() > 20.min(asked.len()) && searched {
                let n = found.iter().filter(|n| due[i].contains(n)).count();
                right += n;
                least = least.min(n);
            }
        }
        took.drain(..20.min(asked.len()));
        let recall = if searched {
            format!(", \"recall_at_10\": {}, \"least_of_10\": {least}", right as f64 / (K * asked.len()) as f64)
        } else {
            String::new()
        };
        println!("{{\"what\": \"search\", \"door\": \"{door}\", \"way\": \"{name}\", {}{recall}}}", spread(took));
    }
    d.close()
}

/// That a text's vector is the same to the last bit by this door and by the
/// crate, and the memory: with the model, and `wait` seconds after its last use.
fn memory(door: &str, from: &str, wait: u64) -> Res<()> {
    let texts = texts(from)?;
    let mut d = Door::open(door)?;
    let say = |d: &Door, when: &str| -> Res<()> {
        println!("{{\"what\": \"memory\", \"door\": \"{}\", \"when\": \"{when}\", \"kib\": {}}}", d.name(), d.holds()?);
        Ok(())
    };
    d.ask("RETURN 1", &[])?;
    say(&d, "started")?;
    if wait == 0 {
        return d.close();
    }
    let embed = |d: &mut Door| d.ask("RETURN size(toFloatList(ai.text.embed($t, 'builtin')))", &[("t", P::Str(texts[0].clone()))]);
    for _ in 0..20 {
        embed(&mut d)?;
    }
    say(&d, "the model used")?;
    std::thread::sleep(Duration::from_secs(wait));
    say(&d, "the model given back")?;
    let began = Instant::now();
    embed(&mut d)?;
    println!("{{\"what\": \"the model read again\", \"door\": \"{}\", \"seconds\": {}}}", d.name(), began.elapsed().as_secs_f64());
    say(&d, "read again")?;
    d.close()
}

/// How many texts have another vector by `door` than by the crate.
fn same(dir: &str, door: &str, from: &str) -> Res<()> {
    let m = model(dir)?;
    let mut d = Door::open(door)?;
    let (mut asked, mut other) = (0, 0);
    for text in texts(from)? {
        let (words, was_cut) = cut(&m, &text)?;
        // One without a word of its own is no vector of a text to ask for.
        if was_cut || words.len() < 3 {
            continue;
        }
        let v = m.vector(&words, &|| false).map_err(|_| "stopped")?;
        let n = d.ask(
            "WITH toFloatList(ai.text.embed($t, 'builtin')) AS a RETURN size([i IN range(0, size($v) - 1) WHERE a[i] <> $v[i]])",
            &[("t", P::Str(text)), ("v", P::Floats(v))],
        )?;
        asked += 1;
        other += usize::from(n != [0]);
    }
    println!("{{\"what\": \"same bits as the crate\", \"door\": \"{}\", \"texts\": {asked}, \"other\": {other}}}", d.name());
    d.close()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let number = |n: &str| n.parse::<u64>().map_err(|_| format!("{n} is no number"));
    let done = match args[..] {
        ["vectors", dir, from, to, threads] => number(threads).and_then(|n| vectors(dir, from, to, n as usize)),
        ["time", dir, from] => time(dir, from),
        ["ping", addr] => Client::connect(addr).map(drop).map_err(|e| e.to_string()),
        ["load", door, pieces] => load(door, pieces),
        ["search", door, pieces, asked, from] => search(door, pieces, asked, from),
        ["memory", door, from, wait] => number(wait).and_then(|n| memory(door, from, n)),
        ["same", dir, door, from] => same(dir, door, from),
        _ => Err("embedown vectors | time | ping | load | search | memory | same: its source says what each takes".to_string()),
    };
    if let Err(e) = done {
        eprintln!("embedown: {e}");
        std::process::exit(1);
    }
}
