//! A start's set-aside of every graph's derived sidecar refuses a directory
//! it cannot list (ledger L-2048).
//!
//! The step holds every graph's sidecar in a paged directory to the clock
//! its store opened at, before the start commits anything, and takes one
//! stamped above the clock out of the way (L-1913, L-1961). A directory it
//! could not list, or an entry it could not read, it skipped, and the start
//! served on: the files in it were judged by nothing, since a start adopts
//! its default graph's file alone. It now refuses, naming the directory, and
//! the start that asked does not serve.

use engram_graph::derived_sidecar::SidecarLeft;
use engram_graph::set_aside_derived_sidecars_ahead_of_their_store;

#[test]
fn a_directory_that_cannot_be_listed_refuses_the_step_by_name() {
    let base = std::env::temp_dir().join(format!("engram-set-aside-unlisted-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("mkdir");

    // A file where the paged directory should be: it cannot be listed.
    let not_a_directory = base.join("paged");
    std::fs::write(&not_a_directory, b"a file").expect("a file in the way");
    let refused = set_aside_derived_sidecars_ahead_of_their_store(&not_a_directory, 41)
        .expect_err("a directory that could not be listed was passed over, and the start would serve");
    assert_eq!(refused.path, not_a_directory, "the refusal names the directory");
    assert_eq!(refused.clock, 41);
    assert!(matches!(refused.left, SidecarLeft::Unjudged), "{:?}", refused.left);
    let said = refused.to_string();
    assert!(
        said.contains("could not be listed") && said.contains(&not_a_directory.display().to_string()),
        "the refusal does not say what could not be listed: {said}"
    );

    // A directory that is not there holds no file: nothing to judge.
    assert_eq!(
        set_aside_derived_sidecars_ahead_of_their_store(&base.join("absent"), 41).expect("no directory, no file"),
        0
    );
    // And one that lists, with no sidecar in it, refuses nothing.
    assert_eq!(set_aside_derived_sidecars_ahead_of_their_store(&base, 41).expect("listed"), 0);

    let _ = std::fs::remove_dir_all(&base);
}
