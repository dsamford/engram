//! The operator's command lines held to the flags each takes (ledger L-1685,
//! L-1779).
//!
//! The binary's commands read their flags by name, and so passed over every
//! other argument in silence: a comparison run with a switch misspelt timed
//! the default arm, `audit verify DIR --beacon FILE` verified as if no beacon
//! file were named, and `open-export FILE --outt OUT` printed the export's
//! cleartext instead of writing it to the owner-only file `--out` names. Each
//! command now holds its command line to a table of the flags it takes, and
//! what each takes after it, before it reads, locks, binds or writes
//! anything ([`arguments_taken`]): the server and the commands `main.rs`
//! parses to tables there, `audit verify|quarantine` to `audit.rs`'s and
//! `open-export` to `export.rs`'s. The checker is in this crate's library,
//! beside those commands, so the embedded library's `engram::tools::audit`,
//! which runs the audit commands as the binary does, refuses what the binary
//! refuses; `open-export` is the binary's alone. The docs gate holds each
//! table to the flags its own command reads, both ways.

/// What a flag of one of the operator's command lines takes after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Takes {
    /// Nothing: the flag is a switch.
    Nothing,
    /// A whole number, which must parse.
    Number,
    /// A value of its own: a path, an address, a mode or a spec.
    Value,
    /// A value, and the flag may be given more than once.
    Values,
}

/// `what`'s command line, `args`, held to `flags`: each argument after its
/// `leading` positional arguments (each named, as `ADDR`) is one of `flags`,
/// given once (`Takes::Values` aside) and followed by what it takes. `first`
/// is where `args[0]` stands on the command line, the program not counted,
/// so an argument the refusal does not repeat is named by its place. `Err`
/// says the first argument that is not taken, for the command to refuse
/// with a usage error's status before it reads anything else.
pub fn arguments_taken(
    what: &str,
    args: &[String],
    first: usize,
    leading: &[&str],
    flags: &[(&str, Takes)],
) -> Result<(), String> {
    let takes = |arg: &str| flags.iter().find(|(f, _)| *f == arg).map(|(_, t)| *t);
    let mut i = args.iter().take(leading.len()).take_while(|a| !a.starts_with('-')).count();
    let mut given: Vec<&str> = Vec::new();
    while let Some(arg) = args.get(i) {
        let Some(t) = takes(arg) else {
            return Err(not_taken(what, arg, first + i, leading, flags));
        };
        // `-d` is `--data-dir` by another name: given beside it, it is given
        // twice.
        let name = if arg == "-d" { "--data-dir" } else { arg.as_str() };
        if t != Takes::Values && given.contains(&name) {
            return Err(format!("`{name}` is given twice to {what}: give it once"));
        }
        given.push(name);
        i += 1;
        if t == Takes::Nothing {
            continue;
        }
        let needs = if t == Takes::Number { "a whole number" } else { "a value" };
        // A flag where the value belongs is a value left out, not a value.
        let Some(value) = args.get(i).filter(|v| takes(v).is_none()) else {
            return Err(format!("`{arg}` needs {needs} after it"));
        };
        if t == Takes::Number && value.parse::<usize>().is_err() {
            return Err(format!("`{arg}` takes a whole number, not `{value}`"));
        }
        i += 1;
    }
    Ok(())
}

/// Why `arg`, at place `at` on the command line, is not taken. Named back
/// only when it is shaped as a flag: what stands where a flag belongs may be
/// anything, a secret pasted in the wrong place among them.
fn not_taken(what: &str, arg: &str, at: usize, leading: &[&str], flags: &[(&str, Takes)]) -> String {
    let flag_shaped = |s: &str| {
        s.strip_prefix("--").or_else(|| s.strip_prefix('-')).is_some_and(|body| {
            !body.is_empty() && body.len() <= 64 && body.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
    };
    let names = || flags.iter().map(|(f, _)| *f);
    // `--flag=value`: the value is never read, whatever the flag.
    if let Some((name, _)) = arg.split_once('=').filter(|(n, _)| flag_shaped(n)) {
        if names().any(|f| f == name) {
            return format!("`{name}` takes its value as the next argument, not after `=`");
        }
        return format!("`{name}=…` is not a flag {what} takes{}", nearest(name, flags));
    }
    if flag_shaped(arg) {
        return format!("`{arg}` is not a flag {what} takes{}", nearest(arg, flags));
    }
    let first = match leading {
        [] => String::new(),
        [one] => format!(", and {one} must be the first argument"),
        more => format!(", and {} must be the first arguments", more.join(" ")),
    };
    format!("argument {at}, not repeated here, is not a flag {what} takes{first}")
}

/// `; did you mean …?`, naming the flag of `flags` closest to `arg`, when one
/// is close.
fn nearest(arg: &str, flags: &[(&str, Takes)]) -> String {
    crate::levers::closest(arg, flags.iter().map(|(f, _)| *f))
        .map_or_else(String::new, |f| format!("; did you mean `{f}`?"))
}
