//! `encrecall` — what Engram's vector index keeps of a corpus's nearest
//! neighbours when the vectors arrive encrypted by a scale-and-perturb
//! scheme, at each noise `β` asked, and what the ciphertexts give away
//! (remediation plan D17).
//!
//! The measurement is [`engram_bench::dcpe`]'s, and its documentation says
//! what each figure is and why it is measured that way. This binary parses a
//! run, prints the table, and writes the document with the engine's own JSON
//! writer. Nothing is timed, so the document carries no rig.

use std::path::PathBuf;

use engram_bench::dcpe::{self, Corpus, KeyForm, Observed, Report, Sweep};
use engram_cypher::json::to_json;

const USAGE: &str = "usage: encrecall --dataset lowrank:<n>:<dim>:<seed>:<rank> | jsonl:<path>
                 --queries Q --k K [--betas 0,0.25,0.5,1,2,4] [--known-pairs 16,64,256]
                 [--keys permutation,rotation] [--key-seed S] [--json OUT]

Measures, IN PROCESS, what Engram's vector index keeps of a corpus's nearest
neighbours when every vector arrives encrypted by a scale-and-perturb scheme:
c = s K m + l, with s a secret scale, K a secret move of the components (by
--keys: none, a permutation, or a dense rotation drawn from the key) and l
uniform in the ball of radius s x beta / 4, drawn in the plaintext's frame and
moved by K, so that the forms of key of one --key-seed give the same vectors,
noise and all, each turned by its own key. Every vector is normalised to unit
length first, so beta is in the unit sphere's units (distances 0 to 2). Each
figure is a mean recall@k against the exact top k by cosine over the PLAINTEXT:

  cosine_ann       the HNSW over the ciphertexts
  cosine_exact     the exhaustive cosine scan over them
  euclidean_exact  the exhaustive euclidean scan, the distance the scheme preserves
  index            the HNSW against the exhaustive cosine scan of the same ciphertexts
  other_key        every query encrypted under another key, beside chance (k/n)
                   and an unrelated query (a random direction's true neighbours)
  by_comp          the same queries, mapped into the corpus key's frame by an
                   observer who reads both keys' ciphertexts and no plaintext,
                   matching each component's variance and covariances between
                   the corpus's first half under its key and its second half
                   under the other
  by_eig           the same, by an observer who pairs the two halves'
                   covariance eigenvectors, largest eigenvalue first, each
                   axis signed by the half's mean or third moment along it
  by_nn            the same observer's pairing refined: each half's vectors,
                   in its 256 axes of most variance, paired with their
                   nearest in the other where each is the other's nearest,
                   and the rotation that best carries the pairs onto each
                   other, each pair weighted by how far its score stands
                   above the 10th best score of either of its vectors
                   against the other half, taken as the next map, until the
                   pairs stop changing or after 30 passes; started from each
                   choice of the signs it could not read on its 8 largest
                   axes (at most 4 of them, 16 starts), every start run 4
                   passes and the half that pair the most on to 8, then the
                   best half of those to 16 and so on (156 passes at most
                   from 16 starts), keeping the map that ends with the most
                   pairs
  starts           how many starts by_nn's refinement searched. A search of
                   one start is never cut, so its figure is what the
                   refinement run to the end finds; in one of more, a start
                   that lines up only after it is dropped is lost, and the
                   figure can be below what every start run to the end finds
  placed           after each observer, the share of the ciphertext's
                   components its map rebuilds (within cosine 0.9 of the keys')
  carried          after each observer, the mean cosine of the other half's
                   vectors taken by its map to the same vectors taken by the
                   keys' map
  ref_eig, ref_nn  an observer who reads ONE key's vectors (the first half)
                   and holds embeddings of its own in the clear (the second
                   half, plaintext): the mean cosine of each stored vector,
                   taken by the eigenvector observer's map into its own
                   frame, to its plaintext, after the pairing and after the
                   refinement
  ref_starts       how many starts ref_nn's refinement searched, as for starts
  recovered        the known-plaintext attack: the mean cosine of a recovered vector
                   to its plaintext (over at most the next 500 rows), from the
                   first p rows' pairs, per --known-pairs

  lowrank:<n>:<dim>:<seed>:<rank>  vecrecall's embedding stand-in, normalised
  jsonl:<path>                     one {\"embedding\": [...]} per line; the LAST Q
                                   lines are the queries and are not indexed

--betas defaults to 0,0.25,0.5,1,2,4 and --known-pairs to the counts of
16,64,256 below the corpus's size; --key-seed (default 1) seeds the key.
--keys lists the forms of key measured, each at every beta: scale (the scale
alone), permutation, rotation; it defaults to permutation,rotation.

The verdict lines say whether cosine keeps the order the scheme preserves,
within 0.01 of the euclidean scan at every beta (if it does not, the
approximate arm needs a euclidean metric), and, when both a permutation and a
rotation were measured, the eigenvector observer's control: at each beta,
whether its refined map (by_nn) recovered the permutation, beside what it
found under the rotation. Each figure is counted above what an answer to
another question finds (the floor: chance, an unrelated query or the
misroute, whichever is most), and the map recovers a key when it finds at
least 0.8 of what the key's own queries find above the floor. Where the
key's own queries find less than 5 times the floor, there are no neighbours
to recover and the line says the beta shows nothing either way. Where the
observer did not recover the permutation, it is weaker than the attack a
permutation falls to, and a figure against the rotation below the same bar
shows nothing about a stronger observer. A figure at the bar is a recovery
of the rotation whether the control passed or not, and the line says so.

Exit 1 when an arm was answered other than as asked or an index did not hold
every vector (the document is written and names it); a refusal is exit 2 and
writes nothing.";

/// Flags that take a value.
const VALUE_FLAGS: &[&str] = &[
    "--dataset",
    "--queries",
    "--k",
    "--betas",
    "--known-pairs",
    "--keys",
    "--key-seed",
    "--json",
];

/// The noise levels a run sweeps unless told otherwise.
const DEFAULT_BETAS: &[f64] = &[0.0, 0.25, 0.5, 1.0, 2.0, 4.0];
/// The known-pair counts a run tries unless told otherwise, those below the
/// corpus's size.
const DEFAULT_PAIRS: &[usize] = &[16, 64, 256];
/// The forms of key a run measures unless told otherwise: the permutation,
/// which is the eigenvector observer's control, and the rotation.
const DEFAULT_KEYS: &[KeyForm] = &[KeyForm::Permutation, KeyForm::Rotation];

/// A parsed command line.
struct Cli {
    dataset: String,
    queries: usize,
    k: usize,
    betas: Vec<f64>,
    known_pairs: Option<Vec<usize>>,
    keys: Vec<KeyForm>,
    key_seed: u64,
    json: Option<PathBuf>,
}

fn refuse(why: &str) -> ! {
    eprintln!("encrecall: {why}\n\n{USAGE}");
    std::process::exit(2);
}

fn list<T: std::str::FromStr>(flag: &str, text: &str) -> Result<Vec<T>, String> {
    text.split(',')
        .map(|t| t.trim().parse::<T>().map_err(|_| format!("{flag} `{text}`: `{t}` is not a number")))
        .collect()
}

fn parse_args(args: &[String]) -> Result<Cli, String> {
    let mut values: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if !VALUE_FLAGS.contains(&a) {
            return Err(format!("`{a}` is not a flag encrecall takes"));
        }
        let Some(v) = args.get(i + 1) else {
            return Err(format!("{a} needs a value"));
        };
        if values.insert(a, v.as_str()).is_some() {
            return Err(format!("{a} is given twice"));
        }
        i += 2;
    }
    let need = |f: &str| values.get(f).copied().ok_or_else(|| format!("{f} is required"));
    let whole = |f: &str, t: &str| t.parse::<usize>().map_err(|_| format!("{f} `{t}` is not a whole number"));
    let betas = match values.get("--betas") {
        Some(t) => list::<f64>("--betas", t)?,
        None => DEFAULT_BETAS.to_vec(),
    };
    if let Some(b) = betas.iter().find(|b| !(b.is_finite() && **b >= 0.0)) {
        return Err(format!("--betas: {b} is not a finite number of at least 0"));
    }
    let keys = match values.get("--keys") {
        Some(t) => t
            .split(',')
            .map(|name| {
                KeyForm::parse(name.trim()).ok_or_else(|| {
                    format!("--keys `{t}`: `{name}` is not a form of key (scale, permutation, rotation)")
                })
            })
            .collect::<Result<Vec<_>, String>>()?,
        None => DEFAULT_KEYS.to_vec(),
    };
    Ok(Cli {
        dataset: need("--dataset")?.to_string(),
        queries: whole("--queries", need("--queries")?)?,
        k: whole("--k", need("--k")?)?,
        betas,
        known_pairs: values.get("--known-pairs").map(|t| list::<usize>("--known-pairs", t)).transpose()?,
        keys,
        key_seed: match values.get("--key-seed") {
            Some(t) => t.parse::<u64>().map_err(|_| format!("--key-seed `{t}` is not a whole number"))?,
            None => 1,
        },
        json: values.get("--json").map(PathBuf::from),
    })
}

/// The corpus `--dataset` names.
fn corpus(spec: &str, queries: usize) -> Result<Corpus, String> {
    if let Some(rest) = spec.strip_prefix("lowrank:") {
        let parts: Vec<&str> = rest.split(':').collect();
        if parts.len() != 4 {
            return Err(format!("--dataset `{spec}`: a low-rank set is lowrank:<n>:<dim>:<seed>:<rank>"));
        }
        let whole = |what: &str, t: &str| {
            t.parse::<u64>()
                .map_err(|_| format!("--dataset `{spec}`: {what} `{t}` is not a whole number"))
        };
        let size = |what: &str, t: &str| whole(what, t).map(|v| usize::try_from(v).unwrap_or(usize::MAX));
        return Corpus::stand_in(
            size("n", parts[0])?,
            size("dim", parts[1])?,
            size("rank", parts[3])?,
            whole("seed", parts[2])?,
            queries,
        )
        .map_err(|e| format!("--dataset `{spec}`: {e}"));
    }
    if let Some(path) = spec.strip_prefix("jsonl:") {
        let path = PathBuf::from(path);
        let f = std::fs::File::open(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let label = path.file_stem().and_then(|s| s.to_str()).unwrap_or("corpus").to_string();
        return Corpus::from_jsonl(std::io::BufReader::new(f), queries, &label)
            .map_err(|e| format!("{}: {e}", path.display()));
    }
    Err(format!("--dataset `{spec}` is neither lowrank:<n>:<dim>:<seed>:<rank> nor jsonl:<path>"))
}

/// An observer's three column headings: its recall, then `placed` and
/// `carried`.
fn observer_header(name: &str) -> String {
    format!("{name:>9}{:>8}{:>9}", "placed", "carried")
}

/// An observer's three cells, under [`observer_header`]'s headings.
fn observer_cells(o: &Observed) -> String {
    format!("{:>9.4}{:>8.3}{:>9.3}", o.recall, o.components, o.carried)
}

/// The table a run prints: the plaintext's baseline, then one block per form
/// of key.
fn table(r: &Report) -> String {
    let pairs: Vec<String> = r
        .keys
        .first()
        .and_then(|k| k.rows.first())
        .map(|row| row.recovered.iter().map(|(p, _)| format!("p={p}")).collect())
        .unwrap_or_default();
    let header = format!(
        "{:<9}{:>11}{:>13}{:>16}{:>8}{:>11}{}{}{}{:>7}{:>9}{:>8}{:>11}  recovered ({})\n",
        "beta",
        "cosine_ann",
        "cosine_exact",
        "euclidean_exact",
        "index",
        "other_key",
        observer_header("by_comp"),
        observer_header("by_eig"),
        observer_header("by_nn"),
        "starts",
        "ref_eig",
        "ref_nn",
        "ref_starts",
        pairs.join(", ")
    );
    let p = &r.plaintext;
    let mut out = format!(
        "{}: {} vectors x {} components, {} queries, k {}; chance {:.4}, an unrelated query {:.4}\n{header}\
         {:<9}{:>11.4}{:>13.4}{:>16.4}{:>8.4}\n",
        r.corpus,
        r.n,
        r.dim,
        r.queries,
        r.k,
        r.chance,
        r.unrelated,
        "plain",
        p.cosine_ann,
        p.cosine_exact,
        p.euclidean_exact,
        p.index
    );
    for key in &r.keys {
        out.push_str(&format!("keys that scale, {}:\n", match key.form {
            KeyForm::Scale => "and nothing else",
            KeyForm::Permutation => "permute",
            KeyForm::Rotation => "rotate",
        }));
        for row in &key.rows {
            let x = &row.recalls;
            let recovered: Vec<String> = row.recovered.iter().map(|(_, c)| format!("{c:.3}")).collect();
            out.push_str(&format!(
                "{:<9}{:>11.4}{:>13.4}{:>16.4}{:>8.4}{:>11.4}{}{}{}{:>7}{:>9.3}{:>8.3}{:>11}  {}\n",
                row.beta,
                x.cosine_ann,
                x.cosine_exact,
                x.euclidean_exact,
                x.index,
                row.other_key,
                observer_cells(&row.by_components),
                observer_cells(&row.by_eigenvectors),
                observer_cells(&row.by_neighbours),
                row.starts,
                row.by_reference.paired,
                row.by_reference.refined,
                row.by_reference.starts,
                recovered.join(", ")
            ));
        }
    }
    out.push_str(&if r.cosine_degrades() {
        format!(
            "cosine falls {:.4} below the euclidean scan at its worst (tolerance {}): the \
             approximate arm needs a euclidean metric\n",
            r.cosine_gap(),
            dcpe::COSINE_GAP_TOLERANCE
        )
    } else {
        format!(
            "cosine is within {} of the euclidean scan at every beta (worst gap {:.4}): it keeps \
             the order the scheme preserves, and the approximate arm needs no euclidean metric\n",
            dcpe::COSINE_GAP_TOLERANCE,
            r.cosine_gap()
        )
    });
    for line in r.control_lines() {
        out.push_str(&line);
        out.push('\n');
    }
    out
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        eprintln!("{USAGE}");
        std::process::exit(2);
    }
    let cli = parse_args(&args).unwrap_or_else(|e| refuse(&e));
    let corpus = corpus(&cli.dataset, cli.queries).unwrap_or_else(|e| refuse(&e));
    let n = corpus.base.len();
    let known_pairs = cli
        .known_pairs
        .clone()
        .unwrap_or_else(|| DEFAULT_PAIRS.iter().copied().filter(|p| *p < n).collect());
    let sweep = Sweep {
        k: cli.k,
        betas: cli.betas.clone(),
        known_pairs,
        key_seed: cli.key_seed,
        forms: cli.keys.clone(),
    };
    dcpe::check(&corpus, &sweep).unwrap_or_else(|e| refuse(&e));
    let report = dcpe::run(&corpus, &sweep).unwrap_or_else(|e| {
        eprintln!("encrecall: {e}");
        std::process::exit(1);
    });
    print!("{}", table(&report));
    if let Some(out) = &cli.json {
        if let Err(e) = std::fs::write(out, to_json(&report.to_value())) {
            eprintln!("encrecall: {}: {e}", out.display());
            std::process::exit(1);
        }
    }
    if !report.failures.is_empty() {
        for f in &report.failures {
            eprintln!("encrecall: FAIL {f}");
        }
        std::process::exit(1);
    }
}
