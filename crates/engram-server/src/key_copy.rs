//! A copy of the keystore read from standard input, to be verified against the
//! live keys without lying on a disk of the server's
//! (`--verify-keystore-backup -`).
//!
//! The copy is a tar archive, as `tar -c` writes it: two of its files are kept,
//! the keystore and the key table, each known by the last part of its name. Every
//! other entry, an unlock file among them, is read past and not kept. Nothing is
//! written anywhere, and every byte read stands in memory that is wiped as it is
//! let go of: the standard library's own buffer over standard input, which is
//! not, is gone round.
//!
//! What it reads: headers of the ustar form, GNU tar's own included, with the
//! long names of either (pax `path` and `size`, GNU `L`). A link or anything else
//! that is no plain file under one of the two names, a name twice, a file past
//! [`MOST_OF_A_FILE`], more than [`MOST_ENTRIES`] entries and an archive without
//! its end are refused by name.

use std::io::Read;

use zeroize::Zeroizing;

/// The most one file of the archive may take, 256 MiB: the table of some million
/// keys.
pub const MOST_OF_A_FILE: u64 = 256 << 20;

/// The most entries the archive may have.
pub const MOST_ENTRIES: usize = 1000;

/// The most a long name's own entry may take.
const MOST_OF_A_NAME: u64 = 64 << 10;

/// The unit a tar archive is made of.
const BLOCK: usize = 512;

/// A copy of the keys, held in memory that is wiped.
#[derive(Default)]
pub struct KeyCopy {
    /// The keystore file; `None` where the archive holds none.
    pub keystore: Option<Zeroizing<Vec<u8>>>,
    /// The key table; `None` where the archive holds none.
    pub table: Option<Zeroizing<Vec<u8>>>,
    /// How many files were read past and not kept.
    pub passed_over: usize,
}

fn field(header: &[u8; BLOCK], from: usize, len: usize) -> &[u8] {
    let field = &header[from..from + len];
    &field[..field.iter().position(|b| *b == 0).unwrap_or(len)]
}

/// A number of a header: octal digits, spaces around them. `None` for any other
/// form, the binary one of files past 8 GiB among them.
fn number(digits: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(digits).ok()?.trim_matches([' ', '\0']);
    if text.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(text, 8).ok()
}

/// Whether the header's sum is the one it states, its own field taken as spaces.
fn sum_stands(header: &[u8; BLOCK]) -> bool {
    let sum: u64 = header.iter().enumerate().map(|(i, b)| if (148..156).contains(&i) { 32 } else { u64::from(*b) }).sum();
    number(field(header, 148, 8)) == Some(sum)
}

/// Fill `into`: `Ok(false)` where nothing is left, refused where the end comes
/// inside it.
fn fill(from: &mut impl Read, into: &mut [u8]) -> Result<bool, String> {
    let mut at = 0;
    while at < into.len() {
        match from.read(&mut into[at..]) {
            Ok(0) if at == 0 => return Ok(false),
            Ok(0) => return Err(cut_short()),
            Ok(n) => at += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("standard input could not be read: {e}")),
        }
    }
    Ok(true)
}

fn cut_short() -> String {
    "the archive on standard input ends before its end: it was cut short on its way, or the command before it failed"
        .to_string()
}

/// [`fill`], where something must be left.
fn whole(from: &mut impl Read, into: &mut [u8]) -> Result<(), String> {
    if fill(from, into)? { Ok(()) } else { Err(cut_short()) }
}

/// The `len` bytes of an entry, and past the fill of its last block. Kept where
/// `keep`, else wiped as they pass.
fn body(from: &mut impl Read, len: u64, keep: bool) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut kept = Zeroizing::new(Vec::new());
    if keep {
        // Sized once, so that no smaller room is left behind unwiped.
        kept.resize(usize::try_from(len).map_err(|_| "a file of the archive is too large".to_string())?, 0);
        whole(from, &mut kept)?;
    } else {
        let mut passing = Zeroizing::new([0u8; 4096]);
        let mut left = len;
        while left > 0 {
            let n = usize::try_from(left).unwrap_or(usize::MAX).min(passing.len());
            whole(from, &mut passing[..n])?;
            left -= n as u64;
        }
    }
    let over = usize::try_from(len % BLOCK as u64).unwrap_or(0);
    if over > 0 {
        let mut rest = Zeroizing::new([0u8; BLOCK]);
        whole(from, &mut rest[..BLOCK - over])?;
    }
    Ok(kept)
}

/// The value of `key` among a pax header's records, `LENGTH KEY=VALUE\n` each.
fn pax<'a>(records: &'a [u8], key: &str) -> Option<&'a str> {
    let mut left = records;
    let mut found = None;
    while !left.is_empty() {
        let space = left.iter().position(|b| *b == b' ')?;
        let len: usize = std::str::from_utf8(&left[..space]).ok()?.parse().ok()?;
        let record = left.get(space + 1..len)?.strip_suffix(b"\n")?;
        left = &left[len..];
        if let Some(value) = record.strip_prefix(key.as_bytes()).and_then(|r| r.strip_prefix(b"=")) {
            found = std::str::from_utf8(value).ok();
        }
    }
    found
}

/// Read the archive `from` to its end, keeping the files called `keystore` and
/// `table`.
pub fn read(from: &mut impl Read, keystore: &str, table: &str) -> Result<KeyCopy, String> {
    let mut copy = KeyCopy::default();
    let mut header = Zeroizing::new([0u8; BLOCK]);
    let (mut long_name, mut long_size): (Option<String>, Option<u64>) = (None, None);
    for nth in 0usize.. {
        let filled = fill(from, &mut header[..]);
        // Asked first: such a stream may be shorter than one header.
        if nth == 0 && header.starts_with(&[0x1f, 0x8b]) {
            return Err("standard input is compressed by gzip, and a plain tar archive is wanted: put `gunzip |` \
                        before it, or make the archive without `z`"
                .to_string());
        }
        if !filled? {
            return Err(if nth == 0 {
                "nothing came on standard input: the command before it gave nothing, or what runs this server passes \
                 none on (`kubectl exec` does with `-i`)"
                    .to_string()
            } else {
                cut_short()
            });
        }
        if header.iter().all(|b| *b == 0) {
            // The end is two such blocks.
            if !fill(from, &mut header[..])? || header.iter().any(|b| *b != 0) {
                return Err(cut_short());
            }
            break;
        }
        if &header[257..262] != b"ustar" || !sum_stands(&header) {
            return Err(if nth == 0 {
                "standard input is no tar archive: one of the keystore and its key table, as `tar -c` writes it, not \
                 encrypted and not compressed, is wanted"
                    .to_string()
            } else {
                "the archive on standard input is damaged: an entry's header doesn't add up".to_string()
            });
        }
        if nth >= MOST_ENTRIES {
            return Err(format!("the archive has more than {MOST_ENTRIES} entries: it is no copy of the keys"));
        }
        let kind = header[156];
        let len = long_size.take().or_else(|| number(&header[124..136])).unwrap_or(u64::MAX);
        if len > MOST_OF_A_FILE {
            return Err(format!("the archive holds a file past {} MiB: it is no copy of the keys", MOST_OF_A_FILE >> 20));
        }
        if matches!(kind, b'x' | b'L' | b'g' | b'K') {
            if len > MOST_OF_A_NAME {
                return Err("the archive holds a name past 64 KiB: it is no copy of the keys".to_string());
            }
            let said = body(from, len, true)?;
            match kind {
                b'x' => {
                    long_name = pax(&said, "path").map(str::to_string);
                    long_size = pax(&said, "size").and_then(|n| n.parse().ok());
                }
                b'L' => long_name = Some(String::from_utf8_lossy(&said).trim_end_matches('\0').to_string()),
                _ => {}
            }
            continue;
        }
        let name = long_name.take().unwrap_or_else(|| String::from_utf8_lossy(field(&header, 0, 100)).into_owned());
        let last = name.trim_end_matches('/').rsplit('/').next().unwrap_or("").to_string();
        let slot = if last == keystore {
            &mut copy.keystore
        } else if last == table {
            &mut copy.table
        } else {
            copy.passed_over += usize::from(kind != b'5');
            body(from, len, false)?;
            continue;
        };
        match kind {
            b'0' | 0 => {}
            b'5' => {
                body(from, len, false)?;
                continue;
            }
            _ => return Err(format!("`{last}` in the archive is a link, or no plain file: archive the file itself")),
        }
        if slot.is_some() {
            return Err(format!("the archive holds `{last}` twice, and which is the copy can't be told"));
        }
        *slot = Some(body(from, len, true)?);
    }
    // What fills the archive's last record: read, so the command before this one
    // can end, and no further than such a record goes.
    let mut rest = Zeroizing::new([0u8; 4096]);
    for _ in 0..256 {
        if !matches!(from.read(&mut rest[..]), Ok(n) if n > 0) {
            break;
        }
    }
    Ok(copy)
}

/// [`read`] over this process's standard input, with no buffer of the standard
/// library's between.
pub fn from_standard_input(keystore: &str, table: &str) -> Result<KeyCopy, String> {
    use std::io::IsTerminal;
    let input = std::io::stdin();
    if input.is_terminal() {
        return Err("`-` reads the copy from standard input, and nothing is piped there".to_string());
    }
    #[cfg(unix)]
    let own = std::os::fd::AsFd::as_fd(&input).try_clone_to_owned();
    #[cfg(windows)]
    let own = std::os::windows::io::AsHandle::as_handle(&input).try_clone_to_owned();
    let mut own = std::fs::File::from(own.map_err(|e| format!("standard input could not be read: {e}"))?);
    read(&mut own, keystore, table)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One entry of an archive: its header, its bytes, the fill of its last block.
    fn entry(name: &str, kind: u8, magic: &[u8; 8], bytes: &[u8]) -> Vec<u8> {
        let mut h = [0u8; BLOCK];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[124..135].copy_from_slice(format!("{:011o}", bytes.len()).as_bytes());
        h[148..156].copy_from_slice(b"        ");
        h[156] = kind;
        h[257..265].copy_from_slice(magic);
        let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
        h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        let mut out = h.to_vec();
        out.extend_from_slice(bytes);
        out.resize(out.len().next_multiple_of(BLOCK), 0);
        out
    }

    const POSIX: &[u8; 8] = b"ustar\x0000";
    const GNU: &[u8; 8] = b"ustar  \0";

    fn plain(name: &str, bytes: &[u8]) -> Vec<u8> {
        entry(name, b'0', POSIX, bytes)
    }

    fn archive(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut out = entries.concat();
        out.extend_from_slice(&[0; 2 * BLOCK]);
        out
    }

    fn told(bytes: &[u8]) -> Result<KeyCopy, String> {
        read(&mut { bytes }, "keystore", "keystore.table")
    }

    fn refused(bytes: &[u8]) -> String {
        told(bytes).err().expect("it was taken")
    }

    #[test]
    fn the_two_files_are_kept_and_everything_else_is_passed_over() {
        let table = vec![7u8; 1500];
        for magic in [POSIX, GNU] {
            let mut bytes = archive(&[
                entry("data.keys/", b'5', magic, b""),
                entry("data.keys/unlock", b'0', magic, b"a secret"),
                entry("data.keys/keystore.table", b'0', magic, &table),
                entry("data.keys/keystore", b'0', magic, b"roots"),
                entry("data.keys/keystore.table.lock", b'0', magic, b""),
            ]);
            bytes.resize(20 * BLOCK, 0);
            let copy = told(&bytes).expect("a copy of the keys");
            assert_eq!(copy.keystore.as_ref().map(|k| k.as_slice()), Some(&b"roots"[..]));
            assert_eq!(copy.table.as_ref().map(|t| t.as_slice()), Some(&table[..]));
            assert_eq!(copy.passed_over, 2, "what isn't kept is said");
        }
    }

    #[test]
    fn a_long_name_is_read_in_either_form() {
        let long = format!("{}/keystore", "a-folder".repeat(20));
        let record = |n: usize| format!("{n} path={long}\n");
        let n = (0..400).find(|n| record(*n).len() == *n).expect("its length counts itself");
        for named in [entry("pax", b'x', POSIX, record(n).as_bytes()), entry("long", b'L', GNU, format!("{long}\0").as_bytes())] {
            let copy = told(&archive(&[named, plain("cut-off-name", b"roots"), plain("b/keystore.table", b"rows")])).expect("read");
            assert_eq!(copy.keystore.as_ref().map(|k| k.as_slice()), Some(&b"roots"[..]));
        }
    }

    #[test]
    fn an_archive_cut_anywhere_is_refused() {
        let whole = archive(&[plain("keystore", b"roots"), plain("keystore.table", &[7; 600]), plain("unlock", b"a secret")]);
        assert!(told(&whole).is_ok(), "THE CONTROL: it is whole");
        for at in [1, 511, 512, 515, 1024, 1600, 2600, whole.len() - 1024, whole.len() - 512, whole.len() - 1] {
            assert!(told(&whole[..at]).is_err(), "cut at {at} it was taken for whole");
        }
        assert!(refused(b"").contains("nothing came"));
    }

    #[test]
    fn what_is_no_copy_is_refused_by_name() {
        let (k, t) = (plain("keystore", b"roots"), plain("keystore.table", b"rows"));
        let twice = archive(&[k.clone(), t.clone(), plain("older/keystore", b"other")]);
        assert!(refused(&twice).contains("`keystore` twice"), "a doubled name was taken");
        let link = archive(&[entry("keystore", b'2', POSIX, b""), t.clone()]);
        assert!(refused(&link).contains("`keystore` in the archive is a link"));
        for len in [40, 3 * BLOCK] {
            let mut gzip = vec![0x1f, 0x8b, 8, 0];
            gzip.resize(len, 9);
            assert!(refused(&gzip).contains("gzip"), "a gzip of {len} bytes isn't named as one");
        }
        assert!(refused(&[9; BLOCK]).contains("no tar archive"));
        let mut damaged = archive(&[k.clone(), t]);
        damaged[2 * BLOCK] ^= 1;
        assert!(refused(&damaged).contains("damaged"));
        let mut large = plain("unlock", b"");
        large[124..135].copy_from_slice(b"77777777777");
        large[148..156].copy_from_slice(b"        ");
        let sum: u32 = large.iter().map(|b| u32::from(*b)).sum();
        large[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        assert!(refused(&archive(&[large])).contains("past 256 MiB"));
        let none = told(&archive(&[k])).expect("an archive");
        assert!(none.table.is_none(), "a table that isn't there");
    }
}
