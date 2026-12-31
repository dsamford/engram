//! WHAT LETS A TEST HAVE A NAMESPACE'S DATABASES SERVED SERVES NONE BY BEING IN
//! THE BUILD: until a test asks for them by name this process answers as a
//! build that serves does. The whole process is asked, so this is alone in its
//! file.

use engram_bolt::server::{ALL_PORTIONS_ARE_IN, databases_are_served, serve_databases_for_test};

#[test]
fn a_build_with_the_seam_answers_as_one_without() {
    assert_eq!(
        databases_are_served(),
        ALL_PORTIONS_ARE_IN,
        "a build serves other than what its portions say, and no test asked it to"
    );
    for on in [true, false] {
        serve_databases_for_test(on);
        assert_eq!(databases_are_served(), on, "a test that asks by name is not heard");
    }
}
