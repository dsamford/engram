//! The header declares exactly the functions the library exports: no more,
//! no fewer — in the source, and in the shared library as it was built.
//!
//! # What this guards
//!
//! `engram.h` is generated from the Rust source, and a gate holds the
//! checked-in copy to that. What neither the generator nor the gate looks at
//! is the artefact a C program actually links. A function can be in the
//! source and missing from the library — dropped by the linker, compiled
//! out by a `cfg` — and then the header promises a symbol that is not
//! there, which a C program finds out at link time on someone else's
//! machine. Or the library can export something the header does not
//! declare: a test hook that shipped.
//!
//! So three lists are compared: the prototypes in the header, the
//! `#[unsafe(no_mangle)]` functions in the source, and the names in the
//! built library's export table. The last is read from the file itself,
//! parsed here by hand so that the test needs no dependency and no external
//! tool: a DLL's export directory on Windows, and the dynamic symbol table
//! (`.dynsym`) of a shared object on Linux and the other ELF platforms.
//!
//! # Where the table cannot be read, the test FAILS
//!
//! A Mach-O library's table is not read here. On such a platform this test
//! does not print a note and pass: a check that reported success for not
//! having looked would be indistinguishable, in a green run, from one that
//! looked. It fails, and says how to say — in so many words, with
//! `ENGRAM_CAPI_SKIP_EXPORT_TABLE=1` — that the table is known not to be
//! checked there. The same holds when no built library is found at all.
//!
//! # What has been run, and what has not
//!
//! The PE reader runs against the built DLL wherever this test runs on
//! Windows. The ELF reader is proved on a shared object assembled in this
//! file, byte by byte, in both word sizes and both byte orders; set
//! `ENGRAM_CAPI_ELF_SAMPLE` to the path of any real shared object and it is
//! read as well, and must yield functions. "Nothing but `engram_*` is
//! exported" is asserted for a DLL, where it has been observed to hold; for
//! a shared object anything else that is exported is printed, not failed
//! on, because which linker-supplied symbols a platform adds was not
//! observed when this was written.
//!
//! The header's constants are held to the library's too: every
//! `ENGRAM_ERR_*` is the number the library's error code has, and every
//! kind's number is the library's.

#![allow(unsafe_code)]

mod common;

use std::collections::BTreeSet;
use std::path::PathBuf;

use common::*;

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// The functions `engram.h` declares.
fn declared(header: &str) -> BTreeSet<String> {
    header
        .lines()
        .filter_map(|line| line.strip_prefix("ENGRAM_API "))
        .map(|rest| {
            // `int32_t engram_name(` — the name is what precedes the
            // parenthesis.
            let before = rest.split('(').next().unwrap_or("");
            before.rsplit(' ').next().unwrap_or("").to_string()
        })
        .collect()
}

/// The functions the source exports, by file: `(name, file)`.
fn exported_by_source() -> Vec<(String, String)> {
    let ffi = crate_dir().join("src").join("ffi");
    let mut out = Vec::new();
    for entry in std::fs::read_dir(&ffi).expect("src/ffi").flatten() {
        let path = entry.path();
        let file = path.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("a source file");
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            if line.trim() != "#[unsafe(no_mangle)]" {
                continue;
            }
            let signature = lines.get(i + 1).copied().unwrap_or("");
            let name = signature
                .trim()
                .strip_prefix("pub unsafe extern \"C\" fn ")
                .unwrap_or_else(|| panic!("{file}:{}: an export that is not `pub unsafe extern \"C\" fn`", i + 2));
            let name: String = name.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
            out.push((name, file.clone()));
        }
    }
    out
}

fn u16_at(b: &[u8], at: usize) -> usize {
    usize::from(u16::from_le_bytes([b[at], b[at + 1]]))
}

fn u32_at(b: &[u8], at: usize) -> usize {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]) as usize
}

/// The names in a PE file's export directory.
fn pe_exports(image: &[u8]) -> BTreeSet<String> {
    assert_eq!(&image[..2], b"MZ", "not a PE file");
    let pe = u32_at(image, 0x3C);
    assert_eq!(&image[pe..pe + 4], b"PE\0\0", "no PE signature");
    let coff = pe + 4;
    let sections = u16_at(image, coff + 2);
    let optional_size = u16_at(image, coff + 16);
    let optional = coff + 20;
    // PE32+ keeps its data directories 112 bytes into the optional header;
    // PE32, 96.
    let directories = match u16_at(image, optional) {
        0x20B => optional + 112,
        0x10B => optional + 96,
        other => panic!("optional header magic 0x{other:X}"),
    };
    let export_rva = u32_at(image, directories);
    assert_ne!(export_rva, 0, "the library has no export directory at all");
    let section_table = optional + optional_size;
    // Where a relative virtual address is in the file.
    let offset = |rva: usize| -> usize {
        for i in 0..sections {
            let s = section_table + i * 40;
            let (virtual_size, virtual_address) = (u32_at(image, s + 8), u32_at(image, s + 12));
            let (raw_size, raw_at) = (u32_at(image, s + 16), u32_at(image, s + 20));
            if rva >= virtual_address && rva < virtual_address + virtual_size.max(raw_size) {
                return rva - virtual_address + raw_at;
            }
        }
        panic!("the address 0x{rva:X} is in no section");
    };
    let directory = offset(export_rva);
    let names = u32_at(image, directory + 24);
    let name_table = offset(u32_at(image, directory + 32));
    (0..names)
        .map(|i| {
            let at = offset(u32_at(image, name_table + i * 4));
            let end = image[at..].iter().position(|b| *b == 0).expect("a name ends") + at;
            String::from_utf8(image[at..end].to_vec()).expect("an export's name is ASCII")
        })
        .collect()
}

/// An integer of `width` bytes at `at`, in the file's byte order — or why
/// there is none: the reader is given a file, and a file can be cut short.
fn elf_int(image: &[u8], at: usize, width: usize, little: bool) -> Result<usize, String> {
    let bytes = at
        .checked_add(width)
        .and_then(|end| image.get(at..end))
        .ok_or_else(|| format!("the file ends before the {width} byte(s) at offset 0x{at:X}"))?;
    let value = if little {
        bytes.iter().rev().fold(0u64, |n, b| (n << 8) | u64::from(*b))
    } else {
        bytes.iter().fold(0u64, |n, b| (n << 8) | u64::from(*b))
    };
    usize::try_from(value).map_err(|_| format!("the value at offset 0x{at:X} does not fit this machine's words"))
}

/// The functions an ELF shared object exports: the defined, global or weak,
/// default-visibility FUNCTION symbols of its dynamic symbol table.
///
/// That is what the dynamic linker resolves a caller's reference against. A
/// symbol that is undefined there is one the library IMPORTS; a local or
/// hidden one is not reachable from outside; an object symbol is data.
fn elf_exports(image: &[u8]) -> Result<BTreeSet<String>, String> {
    if image.get(..4) != Some(b"\x7FELF") {
        return Err("not an ELF file".to_string());
    }
    let wide = match image.get(4) {
        Some(1) => false,
        Some(2) => true,
        other => return Err(format!("its class byte is {other:?}: neither 32- nor 64-bit")),
    };
    let little = match image.get(5) {
        Some(1) => true,
        Some(2) => false,
        other => return Err(format!("its data byte is {other:?}: neither byte order")),
    };
    let int = |at: usize, width: usize| elf_int(image, at, width, little);
    // The section header table: where it is, how large an entry, how many.
    let (table, entry, sections) = if wide {
        (int(0x28, 8)?, int(0x3A, 2)?, int(0x3C, 2)?)
    } else {
        (int(0x20, 4)?, int(0x2E, 2)?, int(0x30, 2)?)
    };
    // One section: its type, where its contents are, how large they are,
    // the section it links to, and the size of one of its entries.
    let section = |index: usize| -> Result<(usize, usize, usize, usize, usize), String> {
        let at = table + index * entry;
        if wide {
            Ok((int(at + 4, 4)?, int(at + 0x18, 8)?, int(at + 0x20, 8)?, int(at + 0x28, 4)?, int(at + 0x38, 8)?))
        } else {
            Ok((int(at + 4, 4)?, int(at + 0x10, 4)?, int(at + 0x14, 4)?, int(at + 0x18, 4)?, int(at + 0x24, 4)?))
        }
    };
    // SHT_DYNSYM is 11.
    let mut dynamic = None;
    for index in 0..sections {
        let found = section(index)?;
        if found.0 == 11 {
            dynamic = Some(found);
            break;
        }
    }
    let Some((_, symbols, size, strings_index, symbol_size)) = dynamic else {
        return Err("it has no dynamic symbol table (.dynsym): it exports nothing a loader can find".to_string());
    };
    if symbol_size == 0 {
        return Err("its dynamic symbol table says a symbol is 0 bytes".to_string());
    }
    let (_, strings, strings_size, _, _) = section(strings_index)?;
    let mut exports = BTreeSet::new();
    for index in 0..size / symbol_size {
        let at = symbols + index * symbol_size;
        // The two layouts hold the same fields in a different order.
        let (name, info, other, defined_in) = if wide {
            (int(at, 4)?, int(at + 4, 1)?, int(at + 5, 1)?, int(at + 6, 2)?)
        } else {
            (int(at, 4)?, int(at + 12, 1)?, int(at + 13, 1)?, int(at + 14, 2)?)
        };
        let (binding, kind, visibility) = (info >> 4, info & 0xF, other & 0x3);
        // Defined here (not section 0), global (1) or weak (2), a function
        // (2), and of default (0) or protected (3) visibility.
        if defined_in == 0 || !(binding == 1 || binding == 2) || kind != 2 || visibility == 1 || visibility == 2 {
            continue;
        }
        if name >= strings_size {
            return Err(format!("symbol {index} names offset {name} of a string table of {strings_size} bytes"));
        }
        let from = strings + name;
        let text = image
            .get(from..)
            .and_then(|rest| rest.iter().position(|b| *b == 0).map(|end| &rest[..end]))
            .ok_or_else(|| format!("symbol {index}'s name runs off the end of the file"))?;
        exports.insert(String::from_utf8_lossy(text).into_owned());
    }
    Ok(exports)
}

/// The functions a shared library exports, whatever its format — or why
/// this test cannot say.
fn exports_of(image: &[u8]) -> Result<BTreeSet<String>, String> {
    if image.starts_with(b"MZ") {
        Ok(pe_exports(image))
    } else if image.starts_with(b"\x7FELF") {
        elf_exports(image)
    } else {
        Err("it is neither a PE nor an ELF file, and this test reads no other format's export table".to_string())
    }
}

/// The built shared library: beside this test's own executable, under the
/// name this platform gives one.
fn built_library() -> Option<PathBuf> {
    let deps = std::env::current_exe().ok()?.parent()?.to_path_buf();
    ["engram_c.dll", "libengram_c.so", "libengram_c.dylib"]
        .into_iter()
        .map(|name| deps.join(name))
        .find(|library| library.is_file())
}

/// Whether the environment says, in so many words, that the built library's
/// export table is known not to be checked here. Printed when it does.
fn export_table_skipped(why: &str) -> bool {
    if std::env::var("ENGRAM_CAPI_SKIP_EXPORT_TABLE").is_ok_and(|v| v == "1") {
        let said = format!(
            "SKIPPED: the built library's export table — {why}. ENGRAM_CAPI_SKIP_EXPORT_TABLE=1 says that is \
             expected here. The header was compared with the SOURCE's exports only: NOTHING WAS CHECKED against \
             the library a program links"
        );
        println!("{said}");
        eprintln!("{said}");
        return true;
    }
    false
}

/// A shared object assembled here: a null section, `.dynsym` and `.dynstr`,
/// holding `symbols` — each a name, its `st_info`, its `st_other` and the
/// section it is defined in.
fn an_elf(wide: bool, little: bool, symbols: &[(&str, u8, u8, u16)]) -> Vec<u8> {
    let put = |out: &mut Vec<u8>, value: u64, width: usize| {
        let bytes = value.to_le_bytes();
        if little {
            out.extend_from_slice(&bytes[..width]);
        } else {
            out.extend(bytes[..width].iter().rev());
        }
    };
    let word = if wide { 8 } else { 4 };
    let (header_size, section_size, symbol_size) = if wide { (64, 64, 24) } else { (52, 40, 16) };

    // The string table: a leading NUL, then each name and its NUL.
    let mut strings = vec![0u8];
    let mut names = Vec::new();
    for (name, ..) in symbols {
        names.push(strings.len() as u64);
        strings.extend_from_slice(name.as_bytes());
        strings.push(0);
    }
    // The symbol table: the null symbol, then each symbol.
    let mut table = vec![0u8; symbol_size];
    for ((_, info, other, defined_in), name) in symbols.iter().zip(&names) {
        put(&mut table, *name, 4);
        if wide {
            table.push(*info);
            table.push(*other);
            put(&mut table, u64::from(*defined_in), 2);
            put(&mut table, 0x1000, 8);
            put(&mut table, 16, 8);
        } else {
            put(&mut table, 0x1000, 4);
            put(&mut table, 16, 4);
            table.push(*info);
            table.push(*other);
            put(&mut table, u64::from(*defined_in), 2);
        }
    }

    let symbols_at = header_size as u64;
    let strings_at = symbols_at + table.len() as u64;
    let sections_at = strings_at + strings.len() as u64;

    let mut out = vec![0x7F, b'E', b'L', b'F', if wide { 2 } else { 1 }, if little { 1 } else { 2 }, 1, 0];
    out.resize(16, 0);
    put(&mut out, 3, 2); // e_type: a shared object
    put(&mut out, 62, 2); // e_machine
    put(&mut out, 1, 4); // e_version
    put(&mut out, 0, word); // e_entry
    put(&mut out, 0, word); // e_phoff
    put(&mut out, sections_at, word); // e_shoff
    put(&mut out, 0, 4); // e_flags
    put(&mut out, header_size as u64, 2); // e_ehsize
    put(&mut out, 0, 2); // e_phentsize
    put(&mut out, 0, 2); // e_phnum
    put(&mut out, section_size as u64, 2); // e_shentsize
    put(&mut out, 3, 2); // e_shnum
    put(&mut out, 0, 2); // e_shstrndx
    assert_eq!(out.len(), header_size, "the header assembled here is the size the format says");
    out.extend_from_slice(&table);
    out.extend_from_slice(&strings);

    // name, type, flags, addr, offset, size, link, info, addralign, entsize
    let section = |out: &mut Vec<u8>, kind: u64, at: u64, size: u64, link: u64, entry: u64| {
        put(out, 0, 4);
        put(out, kind, 4);
        put(out, 0, word);
        put(out, 0, word);
        put(out, at, word);
        put(out, size, word);
        put(out, link, 4);
        put(out, 0, 4);
        put(out, 0, word);
        put(out, entry, word);
    };
    section(&mut out, 0, 0, 0, 0, 0);
    section(&mut out, 11, symbols_at, table.len() as u64, 2, symbol_size as u64); // SHT_DYNSYM
    section(&mut out, 3, strings_at, strings.len() as u64, 0, 0); // SHT_STRTAB
    out
}

/// The ELF reader, proved on shared objects assembled here — in both word
/// sizes and both byte orders — holding one symbol of each kind it must
/// take and each kind it must leave.
#[test]
fn the_elf_reader_finds_the_functions_a_shared_object_exports_and_nothing_else() {
    const GLOBAL_FUNC: u8 = (1 << 4) | 2;
    const WEAK_FUNC: u8 = (2 << 4) | 2;
    const LOCAL_FUNC: u8 = 2;
    const GLOBAL_OBJECT: u8 = (1 << 4) | 1;
    let symbols: &[(&str, u8, u8, u16)] = &[
        ("engram_abi_version", GLOBAL_FUNC, 0, 7),
        ("engram_session_run", GLOBAL_FUNC, 0, 7),
        ("engram_weakly_exported", WEAK_FUNC, 0, 7),
        ("engram_protected", GLOBAL_FUNC, 3, 7),
        // Imported: undefined here.
        ("malloc", GLOBAL_FUNC, 0, 0),
        // Not reachable from outside.
        ("engram_local", LOCAL_FUNC, 0, 7),
        ("engram_hidden", GLOBAL_FUNC, 2, 7),
        ("engram_internal", GLOBAL_FUNC, 1, 7),
        // Data, not a function.
        ("engram_some_table", GLOBAL_OBJECT, 0, 9),
    ];
    let expected: BTreeSet<String> =
        ["engram_abi_version", "engram_protected", "engram_session_run", "engram_weakly_exported"]
            .into_iter()
            .map(str::to_string)
            .collect();
    for (wide, little) in [(true, true), (false, true), (true, false), (false, false)] {
        let image = an_elf(wide, little, symbols);
        assert_eq!(
            exports_of(&image).as_ref(),
            Ok(&expected),
            "a {}-bit, {}-endian shared object",
            if wide { 64 } else { 32 },
            if little { "little" } else { "big" }
        );
        // A file cut short anywhere is refused, never read past.
        for cut in [5, 20, image.len() / 2, image.len() - 1] {
            assert!(exports_of(&image[..cut]).is_err(), "cut at {cut} of {}", image.len());
        }
    }
    // One with no dynamic symbol table exports nothing a loader can find,
    // and is not mistaken for one that exports nothing.
    let mut bare = an_elf(true, true, symbols);
    let sections_at = u64::from_le_bytes(bare[0x28..0x30].try_into().expect("eight bytes")) as usize;
    bare[sections_at + 64 + 4] = 1; // its .dynsym becomes SHT_PROGBITS
    assert!(exports_of(&bare).expect_err("no .dynsym").contains(".dynsym"));
    assert!(exports_of(b"\xCF\xFA\xED\xFE and so on").expect_err("a Mach-O file").contains("neither a PE nor an ELF"));

    // A real one, where the environment names it.
    match std::env::var("ENGRAM_CAPI_ELF_SAMPLE") {
        Ok(path) => {
            let image = std::fs::read(&path).unwrap_or_else(|e| panic!("ENGRAM_CAPI_ELF_SAMPLE={path}: {e}"));
            let exports = elf_exports(&image).unwrap_or_else(|e| panic!("{path}: {e}"));
            assert!(!exports.is_empty(), "{path} was read as exporting no function");
            println!("{path}: {} exported function(s), the first {:?}", exports.len(), exports.iter().next());
        }
        Err(_) => println!("no ENGRAM_CAPI_ELF_SAMPLE: the ELF reader was run on shared objects assembled here"),
    }
}

#[test]
fn the_library_exports_exactly_what_the_header_declares() {
    let header = std::fs::read_to_string(crate_dir().join("include").join("engram.h")).expect("include/engram.h");
    let declared = declared(&header);
    assert!(declared.len() >= 100, "only {} prototypes were read from the header", declared.len());

    // The source: every export is in a file of exports and in the header;
    // an export anywhere else is a test's.
    let source = exported_by_source();
    let mut shipped = BTreeSet::new();
    for (name, file) in &source {
        if file.starts_with("exports_") {
            assert!(shipped.insert(name.clone()), "`{name}` is exported twice");
        } else {
            assert!(
                name.starts_with("engram_test_"),
                "`{name}` is exported from {file}, which is not a file of exports"
            );
            assert!(!declared.contains(name), "the header declares the test export `{name}`");
        }
    }
    let undeclared: Vec<&String> = shipped.difference(&declared).collect();
    let unimplemented: Vec<&String> = declared.difference(&shipped).collect();
    assert!(undeclared.is_empty(), "exported and not in the header: {undeclared:?}");
    assert!(unimplemented.is_empty(), "in the header and not exported: {unimplemented:?}");

    // The artefact. Not finding it, or not being able to read its table, is
    // a FAILURE unless the environment says it is expected: see the top of
    // this file.
    let Some(library) = built_library() else {
        if export_table_skipped("no built library was found beside this test") {
            return;
        }
        panic!(
            "no built shared library (engram_c.dll, libengram_c.so, libengram_c.dylib) is beside this test, so the \
             header could not be compared with what a program links. If that is expected here, say so with \
             ENGRAM_CAPI_SKIP_EXPORT_TABLE=1"
        );
    };
    let image = std::fs::read(&library).expect("the library is readable");
    let exports = match exports_of(&image) {
        Ok(exports) => exports,
        Err(why) => {
            if export_table_skipped(&why) {
                return;
            }
            panic!(
                "{}: {why}. The header could not be compared with what a program links. If that is expected on \
                 this platform, say so with ENGRAM_CAPI_SKIP_EXPORT_TABLE=1",
                library.display()
            );
        }
    };
    let ours: BTreeSet<String> = exports.iter().filter(|n| n.starts_with("engram_")).cloned().collect();
    let missing: Vec<&String> = declared.difference(&ours).collect();
    let extra: Vec<&String> = ours.difference(&declared).collect();
    assert!(
        missing.is_empty(),
        "engram.h declares functions {} does not export: {missing:?}",
        library.display()
    );
    assert!(extra.is_empty(), "{} exports functions the header does not declare: {extra:?}", library.display());
    // And nothing else at all: no symbol of a dependency leaks out of the
    // library under another name. Asserted for a DLL; printed for a shared
    // object, whose linker may add symbols of its own.
    let foreign: Vec<&String> = exports.iter().filter(|n| !n.starts_with("engram_")).collect();
    if image.starts_with(b"MZ") {
        assert!(foreign.is_empty(), "the library exports symbols that are not its own: {foreign:?}");
    } else if !foreign.is_empty() {
        println!("{} also exports, beside its own functions: {foreign:?}", library.display());
    }
    println!("{}: {} exports, each declared in engram.h", library.display(), ours.len());
}

/// What the header says in prose about behaviour a test of this crate
/// holds: the sentence and the test must not come apart, and prose is the
/// one part of the header no compiler reads. Each passage below is one the
/// library is tested to do; each refused passage is one it does not.
#[test]
fn the_headers_prose_says_what_the_library_is_tested_to_do() {
    let header = std::fs::read_to_string(crate_dir().join("include").join("engram.h")).expect("include/engram.h");
    // One line of text: a comment's line breaks fall anywhere.
    let prose: String = header
        .lines()
        .map(|line| line.trim_start().trim_start_matches('*').trim())
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    for said in [
        // A category is asked for, not computed.
        "`engram_status_category` gives a status's",
        "Do not work it out from the number",
        // What ends the process, and what does not.
        "Two things end the process, and only these two",
        "a size there is no memory for is refused",
        // A vector's type field is a byte array.
        "byte array of length 1",
        "`B2 56 CC 01 C6 CC 08`",
        // A chunk nests two deeper than a value.
        "must be safe to `ENGRAM_MAX_DEPTH + 2`",
        // A row that cannot be encoded.
        "passes over it: the fetch after that begins with the next row",
        // The log callback.
        "The function MUST return normally",
        "or a `longjmp` across it, is undefined behaviour",
        "a callback that was installed is still installed",
        "one still waiting in the queue when the callback is removed is counted",
        // The embedding callback.
        "SEVERAL AT ONCE: up to 64",
        "with NO NUL after them",
        "While 16 such calls stand, or hold 64 MiB, the function is not called again",
        // An embedding service outside the process.
        "EVERY TEXT a statement asks a vector for is sent to the host it names",
        "No redirect is followed",
        "After `ENGRAM_ERR_CLOSE_INCOMPLETE` a call may still be running",
        // A failed read.
        "moves nothing: the reader is where it was before the call",
        // Health while closing.
        "answers `ENGRAM_HEALTH_CLOSING` at once",
        // The counters report, and a listener's shutdown.
        "the database's counters that carry no label",
        "its connections are NOT closed",
        // A count the encoding cannot say.
        "A count of more than 2^32 - 1 is refused",
        // A close that could not finish, and one of a poisoned database.
        "That answer is not final, and the handle STAYS",
        "it waits `grace_ms` again",
        "leaves the directory locked until the process exits",
        "what the close of a database that was poisoned returns, with the reason",
        "after a close that could not finish (`ENGRAM_ERR_CLOSE_INCOMPLETE`)",
        // What the library refuses before it is sent, or does not offer.
        "refuses this call with `ENGRAM_ERR_NOT_OFFERED`",
        "What you pass in nests at most 62 levels",
        "is refused with `ENGRAM_ERR_INVALID_ARGUMENT` before it is sent",
        "A sync the disk refuses poisons the database",
        "A database that is closed or closing is refused with `ENGRAM_ERR_CLOSED`",
        "a configuration whose authentication is off",
    ] {
        assert!(prose.contains(said), "the header does not say: {said}");
    }
    for not_said in [
        "thousands digit is the kind of failure",
        "No function unwinds into your code, ends your process",
        "type: one byte",
        "every counter the database keeps",
        "stop accepting, and close its connections",
        "Whatever this returns, the handle names nothing afterwards",
    ] {
        assert!(!prose.contains(not_said), "the header still says: {not_said}");
    }
}

/// The header's numbers are the library's numbers.
#[test]
fn the_headers_numbers_are_the_librarys() {
    let header = std::fs::read_to_string(crate_dir().join("include").join("engram.h")).expect("include/engram.h");
    let define = |name: &str| -> Option<String> {
        header
            .lines()
            .find_map(|l| l.strip_prefix(&format!("#define {name} ")))
            .map(|v| v.trim().to_string())
    };

    // Every error code, by its name: the header's number is the library's,
    // and the library's own answer to "what is this status called" agrees.
    for error in ErrorCode::ALL {
        let name = format!("ENGRAM_ERR_{}", error.name().to_ascii_uppercase());
        assert_eq!(
            define(&name),
            Some(error.number().to_string()),
            "{name} in the header is not the library's number"
        );
        // SAFETY: the out-pointers are `text_of`'s locals.
        let named = text_of(|at, len| unsafe { engram_status_name(i32::from(error.number()), at, len) });
        assert_eq!(named.as_deref(), Ok(error.name()));

        // And its category: what the function answers for the status is a
        // category the header defines, and the one the library gives an
        // error of that code.
        let mut category = -1i32;
        // SAFETY: `category` is a local.
        assert_eq!(unsafe { engram_status_category(i32::from(error.number()), &mut category) }, 0);
        let expected = match error.category() {
            engram::Category::Misuse => "MISUSE",
            engram::Category::Client => "CLIENT",
            engram::Category::Transient => "TRANSIENT",
            engram::Category::Security => "SECURITY",
            engram::Category::Database => "DATABASE",
            _ => "FATAL",
        };
        assert_eq!(
            define(&format!("ENGRAM_CATEGORY_{expected}")),
            Some(category.to_string()),
            "the category of {name}"
        );
    }
    // A status that is no error code has no category: 0 included.
    let mut category = -1i32;
    // SAFETY: `category` is a local, and a null pointer is what is refused.
    unsafe {
        assert_eq!(engram_status_category(0, &mut category), code(ErrorCode::InvalidArgument));
        assert_eq!(engram_status_category(-5, &mut category), code(ErrorCode::InvalidArgument));
        assert_eq!(
            engram_status_category(1014, std::ptr::null_mut()),
            code(ErrorCode::NullPointer)
        );
    }
    assert_eq!(category, -1, "a refused call wrote its out-parameter");
    // The header does not tell a reader to do arithmetic on a code.
    assert!(!header.contains("thousands digit is the kind"), "the header says a category is a code's thousands digit");
    assert!(header.contains("engram_status_category"));
    let codes = header.lines().filter(|l| l.starts_with("#define ENGRAM_ERR_")).count();
    assert_eq!(codes, ErrorCode::ALL.len(), "the header has an error code the library does not");
    // SAFETY: the out-pointers are `text_of`'s locals.
    unsafe {
        assert_eq!(text_of(|at, len| engram_status_name(0, at, len)).as_deref(), Ok("ok"));
        assert_eq!(
            text_of(|at, len| engram_status_name(12345, at, len)),
            Err(code(ErrorCode::InvalidArgument))
        );
    }

    // The kinds: the header's numbers are the library's `ValueKind`.
    use engram::ValueKind as K;
    for (name, kind) in [
        ("NULL", K::Null),
        ("BOOL", K::Bool),
        ("INT", K::Int),
        ("FLOAT", K::Float),
        ("STRING", K::Str),
        ("LIST", K::List),
        ("MAP", K::Map),
        ("NODE", K::Node),
        ("RELATIONSHIP", K::Relationship),
        ("PATH", K::Path),
        ("DATE", K::Date),
        ("TIME", K::Time),
        ("LOCAL_TIME", K::LocalTime),
        ("DATETIME", K::DateTime),
        ("LOCAL_DATETIME", K::LocalDateTime),
        ("DURATION", K::Duration),
        ("PEER", K::Peer),
        ("VECTOR", K::Vector),
        ("MATRIX", K::Matrix),
        ("SPARSE", K::Sparse),
    ] {
        assert_eq!(
            define(&format!("ENGRAM_KIND_{name}")),
            Some((kind as u8).to_string()),
            "ENGRAM_KIND_{name}"
        );
    }

    // The version: the header's, the function's, and the constants' agree.
    // SAFETY: it takes no pointer.
    let version = unsafe { engram_abi_version() };
    assert_eq!(version, (ENGRAM_ABI_MAJOR << 16) | ENGRAM_ABI_MINOR);
    assert_eq!(define("ENGRAM_ABI_MAJOR"), Some(format!("UINT32_C({ENGRAM_ABI_MAJOR})")));
    assert_eq!(define("ENGRAM_ABI_MINOR"), Some(format!("UINT32_C({ENGRAM_ABI_MINOR})")));
    // SAFETY: the out-pointers are `text_of`'s locals.
    let library = text_of(|at, len| unsafe { engram_library_version(at, len) }).expect("a version");
    assert_eq!(library, env!("CARGO_PKG_VERSION"));

    // The snapshot records the same functions the header declares.
    let snapshot = std::fs::read_to_string(crate_dir().join("abi").join(format!("abi-{ENGRAM_ABI_MAJOR}.txt")))
        .expect("the ABI snapshot");
    assert!(snapshot.contains(&format!("abi {ENGRAM_ABI_MAJOR}.{ENGRAM_ABI_MINOR}\n")));
    let recorded: BTreeSet<String> = snapshot
        .lines()
        .filter_map(|l| l.strip_prefix("fn "))
        .map(|rest| {
            let before = rest.split('(').next().unwrap_or("");
            before.rsplit(' ').next().unwrap_or("").to_string()
        })
        .collect();
    assert_eq!(recorded, declared(&header), "the snapshot and the header disagree about what is exported");
}
