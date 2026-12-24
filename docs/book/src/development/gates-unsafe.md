# Unsafe code and the C ABI

`unsafe-fence` keeps `unsafe` in the few files that need it. `capi-abi` keeps the C
header and the ABI's version true to the source. Read this page before you write
`unsafe`, or change anything in `crates/engram-capi`.

## `unsafe-fence`

The workspace lint denies `unsafe`, and most crate roots forbid it. One attribute can
switch a lint off, so this gate checks from outside, over the source's tokens. A word
in a comment or a string is not a finding.

### Where `unsafe` may be written

| file | may write | for |
|---|---|---|
| `crates/engram-capi/src/ffi/` and that crate's `tests/` | `unsafe`, `extern`, exported symbols | the C ABI and its tests |
| `crates/engram-keystore/src/windows.rs` | the keyword only | access control lists, owner-only files, volume and file identity |
| `crates/engram-server/src/console.rs` | the keyword, and `extern "system" fn` for its handler | holding a console close, logoff or shutdown until the audit trail is beaconed |
| `crates/engram-server/src/service.rs` | the same | running as a Windows service |
| `crates/engram-server/src/process_memory_windows.rs`, `process_memory_macos.rs` | the keyword only | how much memory the process holds and may use |
| `crates/engram-server/src/process_cpus_windows.rs` | the keyword only | the CPUs the process is confined to |

Each platform file is compiled only on its platform, calls the system through
`windows-sys` or `libc`, declares no foreign interface of its own and exports nothing.

### What is refused everywhere

- `repr(C)` and `repr(packed)`: the ABI has no public structs.
- `link_section`, `link_name` and `include!`.
- `#[path]`, except in the test files and fuzz targets the gate lists.
- A workspace member that is a procedural macro.
- A member that does not take the workspace's lints.
- A waiver of the lint (`#[allow(unsafe_code)]`) other than the expected ones.

The C ABI crate has three more limits. Its root holds exactly two modules, `safe` and `ffi`.
Its source may use only the attributes, derives and macros the gate lists, and its manifest
only the listed dependencies.

### The shape of an export

Every exported function is one call into the guard, which turns a panic into a status
code. The gate checks the body's shape: the call's arguments are a name or a literal,
the error sink as it is always written, and a closure last. Nothing is computed outside
the guard, no macro generates an export, and the file is not compiled conditionally.

## `capi-abi`

The gate renders three files in `crates/engram-capi/` from the Rust source and compares
them with the checked-in copies:

| file | holds |
|---|---|
| `include/engram.h` | every prototype with its documentation, the constants, the error codes and the handle types |
| `abi/abi-<major>.txt` | one line for each function, constant and type: what the next change is judged against |
| `abi/error-codes.txt` | `name = number` for each error code |

### Change the ABI

1. Edit the export, by hand, using only the types the gate knows. It refuses any other
   type.
2. Raise the ABI version if the change needs it:

   | change | version |
   |---|---|
   | a function, constant or type added | a higher minor |
   | one removed, or its signature or value changed | a higher major |
   | a parameter renamed | a higher major, or `--renamed old=new` to declare that it is only a rename |
   | two parameters swapped | a higher major, whatever is declared |
   | an error code renumbered or removed | never allowed |

3. Rewrite the files, and commit them with the change:

   ```sh
   cargo xtask capi-abi --bless
   cargo xtask capi-abi --bless --renamed old=new
   ```

A bless that breaks a rule is refused. So is one with the header checked in and a
snapshot missing, because there would be nothing to judge against. `--bless --init`
records a first baseline, and works only while the ABI is 0.1 and the crate is not
published.

C does not check a prototype against a definition written in another language, so a
header written by hand could be wrong and still link. That is why it is rendered.

## In the source

| What | Where |
|---|---|
| the fence | [`xtask/src/unsafe_fence.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/unsafe_fence.rs) |
| the renderer, the version rules, `init_refused` | [`xtask/src/capi_abi.rs`](https://github.com/dsamford/engram/blob/main/xtask/src/capi_abi.rs) |
| the header | [`crates/engram-capi/include/engram.h`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/include/engram.h) |
| the crate's two modules, `safe` and `ffi` | [`crates/engram-capi/src/lib.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-capi/src/lib.rs) |

## Next

- [The C API](../embedding/c-api.md)
