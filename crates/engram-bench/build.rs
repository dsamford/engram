//! One family of the statement catalogue is an application's own statements
//! (`private/retrieval.json`), which no tree carries: the file is kept outside
//! it (ledger L-2405) and placed here to run the family. Where the file is
//! present the family is compiled in (`cfg(application_families)`); where it
//! is not, the crate builds without it, and nothing refers to it.

fn main() {
    println!("cargo::rustc-check-cfg=cfg(application_families)");
    println!("cargo::rerun-if-changed=private/retrieval.json");
    if std::path::Path::new("private/retrieval.json").exists() {
        println!("cargo::rustc-cfg=application_families");
    }
}
