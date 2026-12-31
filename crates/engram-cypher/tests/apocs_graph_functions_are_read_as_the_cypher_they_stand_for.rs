//! `apoc.node.degree`, `apoc.any.properties` and `apoc.label.exists` are other Cypher under another name: the parser
//! gives the tree that Cypher gives, so whatever holds the one holds the other.

use engram_cypher::parse_expression;

fn tree(src: &str) -> String {
    format!("{:?}", parse_expression(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")))
}

#[test]
fn each_gives_the_tree_of_what_it_stands_for() {
    for (apoc, cypher) in [
        ("apoc.node.degree(n)", "COUNT { (n)--() }"),
        ("apoc.node.degree(n, '')", "COUNT { (n)--() }"),
        ("apoc.node.degree(n, null)", "COUNT { (n)--() }"),
        ("apoc.node.degree(n, 'KNOWS')", "COUNT { (n)-[:KNOWS]-() }"),
        ("apoc.node.degree(n, 'KNOWS>')", "COUNT { (n)-[:KNOWS]->() }"),
        ("apoc.node.degree(n, '<KNOWS')", "COUNT { (n)<-[:KNOWS]-() }"),
        ("apoc.node.degree(n, '<KNOWS>')", "COUNT { (n)-[:KNOWS]-() }"),
        ("apoc.node.degree(n, '>')", "COUNT { (n)-->() }"),
        ("apoc.node.degree(n, 'A>|<B')", "COUNT { (n)-[:A]->() } + COUNT { (n)<-[:B]-() }"),
        ("apoc.node.degree(n, 'has space')", "COUNT { (n)-[:`has space`]-() }"),
        ("apoc.node.degree.in(n)", "COUNT { (n)<--() }"),
        ("apoc.node.degree.in(n, 'A')", "COUNT { (n)<-[:A]-() }"),
        ("apoc.node.degree.out(n, 'A')", "COUNT { (n)-[:A]->() }"),
        ("apoc.any.properties(n)", "properties(n)"),
        ("apoc.any.properties(n, null)", "properties(n)"),
        ("apoc.label.exists(n, 'Person')", "n:Person"),
        ("apoc.label.exists(n, $l)", "$l IN labels(n)"),
    ] {
        assert_eq!(tree(apoc), tree(cypher), "`{apoc}`");
    }
}

#[test]
fn what_it_does_not_take_is_refused_by_what_it_does() {
    for (src, takes) in [
        ("apoc.node.degree()", "a variable that holds a node"),
        ("apoc.node.degree(nodes(p)[0])", "a variable that holds a node"),
        ("apoc.node.degree(n, $types)", "written out"),
        ("apoc.any.properties()", "a node, a relationship or a map"),
        ("apoc.label.exists(n)", "the name of a label"),
    ] {
        let e = parse_expression(src).expect_err(src).to_string();
        assert!(e.contains(takes), "`{src}`: {e}");
    }
    let many = vec!["A"; 65].join("|");
    let e = parse_expression(&format!("apoc.node.degree(n, '{many}')")).expect_err("too many").to_string();
    assert!(e.contains("at most 64"), "{e}");
    parse_expression(&format!("apoc.node.degree(n, '{}')", vec!["A"; 64].join("|"))).expect("64 are within the statement's stack");
}
