# Regular expressions

The `=~` operator tests whether a whole string matches a pattern. Its cost grows linearly with the length of
the string, so no pattern can hang a query. Use this page for the supported syntax and what is refused.

```cypher
CREATE (:File {path: 'src/main.rs'}), (:File {path: 'README.md'});
MATCH (f:File) WHERE f.path =~ '.*\\.rs' RETURN f.path;
```

A backslash in a Cypher string is written twice, so the pattern here is `.*\.rs`. A
[trigram index](./trigram-index.md) can answer `=~` without scanning every node.

## The whole string must match

`=~` works like Java's `String.matches`. It does not search inside the string:

```cypher
RETURN 'foo' =~ 'oo';
RETURN 'foo' =~ '.*oo';
RETURN 'foo' =~ 'foo';
```

The answers are `false`, `true` and `true`.

- `null` on either side gives `null`.
- Anything else that is not a string is an error. `3 =~ '3'` fails.
- Capture groups are accepted and capture nothing, because the answer is only true or false.
- Lazy quantifiers such as `a*?` are accepted and change nothing.
- `(?m)` makes `^` and `$` match at line breaks inside the pattern. The whole value must still match, so
  `'(?m)^secret$'` does not match a two-line value whose second line is `secret`.

## Supported syntax

| | |
|---|---|
| literals | `abc` |
| any character | `.`, except a newline unless `(?s)` |
| classes | `[abc]`, `[a-z]`, `[^a-z]`, `[a-z&&[^aeiou]]` |
| shorthands | `\d \D \w \W \s \S` |
| escapes | `\\ \. \+ \* \? \( \) \[ \] \{ \} \| \^ \$ \/ \n \r \t \f \v \a \xHH \uHHHH` |
| alternation | `a\|b` |
| groups | `(…)`, `(?:…)`, `(?<name>…)` |
| quantifiers | `*`, `+`, `?`, `{n}`, `{n,}`, `{n,m}` and their lazy forms |
| anchors and boundaries | `^ $ \A \z \b \B`. The match is already anchored |
| flags | `(?i)`, `(?s)`, `(?m)`, and scoped forms such as `(?i:…)` |
| Unicode classes | `\p{L}`, `\p{Han}`, `\P{…}` |
| POSIX classes | `[[:alpha:]]`, `[[:digit:]]` and the rest |

**Characters, not bytes.** `.` matches one whole character: `'é' =~ '.'` is true and `'é' =~ '..'` is false.

**Case.** `(?i)` uses Unicode simple case folding, one character to one character. It matches the Kelvin sign
with `k`. It does not match `ß` with `ss`. There is no locale.

## What is refused

Java accepts some constructs that Engram cannot run. They are refused by name, with
`Neo.ClientError.Statement.SemanticError`, because reading them another way would match different strings without any
sign of it.

| refused | written |
|---|---|
| backreferences | `\1`, `\k<name>` |
| lookahead and lookbehind | `(?=`, `(?!`, `(?<=`, `(?<!` |
| atomic groups | `(?>` |
| possessive quantifiers | `*+`, `++`, `?+`, `{2}+` |
| literal quoting | `\Q…\E` |
| the match-start anchor | `\G` |
| comment groups, conditional groups | `(?#…)`, `(?(…)…)` |
| extended mode | `(?x)` |

A malformed pattern is refused too: a quantifier with nothing before it, such as `*`, or a brace that
is not a repetition, such as `a{foo}`. Write `a\\{foo\\}` for a literal brace.

> **Known limit.** Extended mode is refused only when `x` is the first flag. `(?ix)` is accepted and turns it
> on: spaces in the pattern are then ignored, and a `#` makes the pattern fail with `unclosed group`. Do not
> combine `x` with other flags.

A count with nothing to repeat counts nothing, as in Java: `a{2}{2}` is `a{2}`, and `{2}` alone matches the empty string.
One difference from Java: a quantifier upon a quantifier, such as `a**` or `a{2}*`, is accepted here.

## Limits

| limit | value | past it |
|---|---|---|
| compiled size of a pattern | 1 MiB | refused before it is built. `a{99999}`, `(a{1000}){1000}` and `(ab{500}){500}` are examples. A hand-written pattern takes a few kilobytes |
| patterns kept compiled | 64 for each engine thread | the least recently used is compiled again when needed. This bounds compiled patterns to 64 MiB a thread |
| the matcher's working cache | 256 KiB a pattern | it uses a slower method and gives the same answer |

Patterns that hang a backtracking engine run at once here:

```cypher
RETURN 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' =~ '(a+)+b';
```

This returns `false` immediately. The matcher is a finite automaton (Rust's `regex` crate), which cannot
backtrack. That matters because a pattern in a `WHERE` runs for every row.

## In the source

| What | Where |
|---|---|
| refusals, anchoring and limits | [`crates/engram-cypher/src/regex/mod.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/regex/mod.rs): `Regex::compile`, `refuse_unsupported`, `SIZE_LIMIT` |
| the compiled-pattern cache | [`crates/engram-cypher/src/regex/cache.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/src/regex/cache.rs): `compile_cached` |
| tests | [`a_regex_match_is_a_full_match_not_a_search.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/tests/a_regex_match_is_a_full_match_not_a_search.rs), [`a_hostile_regex_is_refused_or_bounded_never_trusted.rs`](https://github.com/dsamford/engram/blob/main/crates/engram-cypher/tests/a_hostile_regex_is_refused_or_bounded_never_trusted.rs) |
