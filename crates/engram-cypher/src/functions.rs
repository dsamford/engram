//! The functions a statement may call, as `SHOW FUNCTIONS` lists them.
//!
//! The evaluator finds a function by its name, and the parser reads a few of
//! them as another form ([`Function::is_read`]). This list says of each what a
//! name does not: what it takes, what it gives, and what it is for. A function
//! is listed only while a statement can call it ([`listed`] asks the evaluator
//! and the parser for each), and a test holds the evaluator's own names to this
//! list, so neither has one the other has not.

/// One function: its signature, and what it is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Function {
    /// `name(argument :: TYPE, [optional :: TYPE]) :: TYPE`, its name as it is
    /// usually written.
    pub signature: &'static str,
    /// The kind of function, in Neo4j's words where Neo4j has it; empty for
    /// APOC's.
    pub category: &'static str,
    /// What it answers.
    pub description: &'static str,
}

/// One argument of a function, or of a procedure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argument {
    /// Its name, which no call writes.
    pub name: &'static str,
    /// Its Cypher type.
    pub ty: &'static str,
    /// Whether a call may leave it out.
    pub optional: bool,
}

/// What the grammar reads as a form of its own, and the evaluator never as a
/// call.
const FORMS: [&str; 5] = ["all", "any", "none", "single", "reduce"];

impl Function {
    /// Its name as it is usually written: a call may write it in any case.
    pub fn name(&self) -> &'static str {
        self.signature.split('(').next().unwrap_or_default()
    }

    /// What it takes, in order.
    pub fn arguments(&self) -> Vec<Argument> {
        let Some((_, rest)) = self.signature.split_once('(') else {
            return Vec::new();
        };
        let inside = rest.rsplit_once(") :: ").map_or("", |(inside, _)| inside);
        let written: Vec<&'static str> = if FORMS.contains(&self.name()) {
            let words = [" IN ", " WHERE ", " = ", " | "];
            words.iter().fold(inside.split(", ").collect(), |parts: Vec<&'static str>, word| {
                parts.into_iter().flat_map(|p| p.split(*word)).collect()
            })
        } else {
            inside.split(", ").collect()
        };
        written
            .into_iter()
            .filter_map(|written| {
                let bare = written.trim_start_matches('[').trim_end_matches(']');
                let (name, ty) = bare.split_once(" :: ")?;
                Some(Argument { name, ty, optional: written.starts_with('[') })
            })
            .collect()
    }

    /// The type of what it gives.
    pub fn returns(&self) -> &'static str {
        self.signature.rsplit_once(") :: ").map_or("", |(_, ty)| ty)
    }

    /// Whether it gathers over rows.
    pub fn aggregates(&self) -> bool {
        let name = self.name().to_ascii_lowercase();
        crate::eval::is_aggregate_fn(crate::parser::other_name_of(&name).unwrap_or(&name))
    }

    /// Whether a statement can call it: the evaluator has it, or the parser
    /// reads it as what it stands for.
    pub fn is_read(&self) -> bool {
        let name = self.name().to_ascii_lowercase();
        FORMS.contains(&name.as_str())
            || crate::eval::is_known_function(crate::parser::other_name_of(&name).unwrap_or(&name))
            || crate::clause::is_of_the_csv_record(&name)
            || !matches!(crate::apoc::graph::read(&name, &mut Vec::new()), Ok(None))
    }
}

/// The functions a statement may call, by name.
pub fn listed() -> Vec<&'static Function> {
    let mut all: Vec<&'static Function> = FUNCTIONS.iter().filter(|f| f.is_read()).collect();
    all.sort_by_key(|f| f.name().to_ascii_lowercase());
    all
}

const fn f(category: &'static str, signature: &'static str, description: &'static str) -> Function {
    Function { signature, category, description }
}

const AGGREGATING: &str = "Aggregating";
const LIST: &str = "List";
const LOGARITHMIC: &str = "Logarithmic";
const NUMERIC: &str = "Numeric";
const PREDICATE: &str = "Predicate";
const SCALAR: &str = "Scalar";
const SPATIAL: &str = "Spatial";
const STRING: &str = "String";
const TEMPORAL: &str = "Temporal";
const TRIGONOMETRIC: &str = "Trigonometric";
const VECTOR: &str = "Vector";
/// Functions Neo4j has none of.
const ENGRAM: &str = "Engram";
/// APOC's, which Neo4j lists under no category.
const APOC: &str = "";

/// Every function, a group at a time.
#[rustfmt::skip]
pub const FUNCTIONS: &[Function] = &[
    // ── Over rows ───────────────────────────────────────────────────────
    f(AGGREGATING, "avg(input :: INTEGER | FLOAT | DURATION) :: INTEGER | FLOAT | DURATION", "The average of the values, nulls left out."),
    f(AGGREGATING, "collect(input :: ANY) :: LIST<ANY>", "The values as a list, nulls left out."),
    f(AGGREGATING, "collect_list(input :: ANY) :: LIST<ANY>", "GQL's name for collect()."),
    f(AGGREGATING, "count(input :: ANY) :: INTEGER", "How many of the values are not null; count(*) counts the rows."),
    f(AGGREGATING, "max(input :: ANY) :: ANY", "The greatest of the values."),
    f(AGGREGATING, "min(input :: ANY) :: ANY", "The least of the values."),
    f(AGGREGATING, "percentileCont(input :: FLOAT, percentile :: FLOAT) :: FLOAT", "The value at a percentile, between the two nearest where it falls between them."),
    f(AGGREGATING, "percentileDisc(input :: INTEGER | FLOAT, percentile :: FLOAT) :: INTEGER | FLOAT", "The value nearest a percentile."),
    f(AGGREGATING, "percentile_cont(input :: FLOAT, percentile :: FLOAT) :: FLOAT", "GQL's name for percentileCont()."),
    f(AGGREGATING, "percentile_disc(input :: INTEGER | FLOAT, percentile :: FLOAT) :: INTEGER | FLOAT", "GQL's name for percentileDisc()."),
    f(AGGREGATING, "stDev(input :: FLOAT) :: FLOAT", "The standard deviation of a sample."),
    f(AGGREGATING, "stDevP(input :: FLOAT) :: FLOAT", "The standard deviation of a whole population."),
    f(AGGREGATING, "stdev_pop(input :: FLOAT) :: FLOAT", "GQL's name for stDevP()."),
    f(AGGREGATING, "stdev_samp(input :: FLOAT) :: FLOAT", "GQL's name for stDev()."),
    f(AGGREGATING, "sum(input :: INTEGER | FLOAT | DURATION) :: INTEGER | FLOAT | DURATION", "The sum of the values, nulls left out."),
    // ── Predicates ──────────────────────────────────────────────────────
    f(PREDICATE, "all(variable :: VARIABLE IN list :: LIST<ANY> WHERE predicate :: ANY) :: BOOLEAN", "Whether the predicate holds for every element of a list."),
    f(PREDICATE, "any(variable :: VARIABLE IN list :: LIST<ANY> WHERE predicate :: ANY) :: BOOLEAN", "Whether the predicate holds for an element of a list."),
    f(PREDICATE, "exists(input :: ANY) :: BOOLEAN", "Whether a property is there, or a pattern has a match."),
    f(PREDICATE, "isEmpty(input :: LIST<ANY> | MAP | STRING) :: BOOLEAN", "Whether a list, a map or a string is empty."),
    f(PREDICATE, "none(variable :: VARIABLE IN list :: LIST<ANY> WHERE predicate :: ANY) :: BOOLEAN", "Whether the predicate holds for no element of a list."),
    f(PREDICATE, "single(variable :: VARIABLE IN list :: LIST<ANY> WHERE predicate :: ANY) :: BOOLEAN", "Whether the predicate holds for exactly one element of a list."),
    // ── Of one value ────────────────────────────────────────────────────
    f(SCALAR, "file() :: STRING", "The file LOAD CSV read this row from, as the statement names it."),
    f(SCALAR, "linenumber() :: INTEGER", "The record of its file LOAD CSV read this row from, counted from 1."),
    f(SCALAR, "char_length(input :: STRING) :: INTEGER", "The number of characters of a string."),
    f(SCALAR, "character_length(input :: STRING) :: INTEGER", "The number of characters of a string."),
    f(SCALAR, "coalesce(input :: ANY) :: ANY", "The first of its arguments that is not null, of as many as are given."),
    f(SCALAR, "elementId(input :: NODE | RELATIONSHIP) :: STRING", "The element id of a node or a relationship."),
    f(SCALAR, "endNode(input :: RELATIONSHIP) :: NODE", "The node a relationship ends at."),
    f(SCALAR, "head(list :: LIST<ANY>) :: ANY", "The first element of a list."),
    f(SCALAR, "id(input :: NODE | RELATIONSHIP) :: INTEGER", "The internal number of a node or a relationship; elementId() is the id to keep."),
    f(SCALAR, "last(list :: LIST<ANY>) :: ANY", "The last element of a list."),
    f(SCALAR, "length(input :: PATH) :: INTEGER", "The number of relationships of a path."),
    f(SCALAR, "nullIf(v1 :: ANY, v2 :: ANY) :: ANY", "Null where the two are equal, and the first otherwise."),
    f(SCALAR, "path_length(input :: PATH) :: INTEGER", "GQL's name for length()."),
    f(SCALAR, "properties(input :: NODE | RELATIONSHIP | MAP) :: MAP", "The properties of a node or a relationship as a map."),
    f(SCALAR, "randomUUID() :: STRING", "A random UUID, another for each call."),
    f(SCALAR, "size(input :: STRING | LIST<ANY>) :: INTEGER", "The number of elements of a list, or of characters of a string."),
    f(SCALAR, "startNode(input :: RELATIONSHIP) :: NODE", "The node a relationship begins at."),
    f(SCALAR, "timestamp() :: INTEGER", "The statement's time, in milliseconds since 1970 in UTC."),
    f(SCALAR, "toBoolean(input :: STRING | BOOLEAN | INTEGER) :: BOOLEAN", "The value as a boolean: of an integer, false for 0 and true for any other; null where a string is none."),
    f(SCALAR, "toBooleanOrNull(input :: ANY) :: BOOLEAN", "The value as a boolean, as toBoolean() has it, or null."),
    f(SCALAR, "toFloat(input :: STRING | INTEGER | FLOAT) :: FLOAT", "The value as a float; null where a string is none."),
    f(SCALAR, "toFloatOrNull(input :: ANY) :: FLOAT", "The value as a float, or null."),
    f(SCALAR, "toInteger(input :: STRING | INTEGER | FLOAT | BOOLEAN) :: INTEGER", "The value as an integer; null where a string is none."),
    f(SCALAR, "toIntegerOrNull(input :: ANY) :: INTEGER", "The value as an integer, or null."),
    f(SCALAR, "type(input :: RELATIONSHIP) :: STRING", "The type of a relationship."),
    f(SCALAR, "valueType(input :: ANY) :: STRING", "The Cypher type of a value, as text."),
    // ── Lists ───────────────────────────────────────────────────────────
    f(LIST, "keys(input :: NODE | RELATIONSHIP | MAP) :: LIST<STRING>", "The names of the properties of a node or a relationship, or of a map's entries."),
    f(LIST, "labels(input :: NODE) :: LIST<STRING>", "The labels of a node."),
    f(LIST, "nodes(input :: PATH) :: LIST<NODE>", "The nodes of a path."),
    f(LIST, "range(start :: INTEGER, end :: INTEGER, [step :: INTEGER]) :: LIST<INTEGER>", "The integers from one to another, both among them, a step apart."),
    f(LIST, "reduce(accumulator :: VARIABLE = initial :: ANY, variable :: VARIABLE IN list :: LIST<ANY> | expression :: ANY) :: ANY", "A value carried through a list, an element at a time."),
    f(LIST, "relationships(input :: PATH) :: LIST<RELATIONSHIP>", "The relationships of a path."),
    f(LIST, "reverse(input :: STRING | LIST<ANY>) :: STRING | LIST<ANY>", "A list or a string from its end to its beginning."),
    f(LIST, "tail(input :: LIST<ANY>) :: LIST<ANY>", "A list without its first element."),
    f(LIST, "toBooleanList(input :: LIST<ANY>) :: LIST<BOOLEAN>", "Each element as a boolean, as toBoolean() has it, or null."),
    f(LIST, "toFloatList(input :: LIST<ANY>) :: LIST<FLOAT>", "Each element as a float, or null."),
    f(LIST, "toIntegerList(input :: LIST<ANY>) :: LIST<INTEGER>", "Each element as an integer, or null."),
    f(LIST, "toStringList(input :: LIST<ANY>) :: LIST<STRING>", "Each element as a string, or null."),
    // ── Numbers ─────────────────────────────────────────────────────────
    f(NUMERIC, "abs(input :: INTEGER | FLOAT) :: INTEGER | FLOAT", "The absolute value of a number."),
    f(NUMERIC, "ceil(input :: FLOAT) :: FLOAT", "The least whole number that is not less."),
    f(NUMERIC, "ceiling(input :: FLOAT) :: FLOAT", "GQL's name for ceil()."),
    f(NUMERIC, "floor(input :: FLOAT) :: FLOAT", "The greatest whole number that is not greater."),
    f(NUMERIC, "isNaN(input :: INTEGER | FLOAT) :: BOOLEAN", "Whether a number is not a number."),
    f(NUMERIC, "rand() :: FLOAT", "A random number from 0, which it can be, to 1, which it cannot; another for each call."),
    f(NUMERIC, "round(value :: FLOAT, [precision :: INTEGER], [mode :: STRING]) :: FLOAT", "A number rounded, to so many digits and in the way named."),
    f(NUMERIC, "sign(input :: INTEGER | FLOAT) :: INTEGER", "-1, 0 or 1, as a number is under, at or over zero."),
    f(LOGARITHMIC, "e() :: FLOAT", "The base of the natural logarithm."),
    f(LOGARITHMIC, "exp(input :: FLOAT) :: FLOAT", "e to a power."),
    f(LOGARITHMIC, "ln(input :: FLOAT) :: FLOAT", "GQL's name for log()."),
    f(LOGARITHMIC, "log(input :: FLOAT) :: FLOAT", "The natural logarithm."),
    f(LOGARITHMIC, "log10(input :: FLOAT) :: FLOAT", "The logarithm to base 10."),
    f(LOGARITHMIC, "sqrt(input :: FLOAT) :: FLOAT", "The square root."),
    f(TRIGONOMETRIC, "acos(input :: FLOAT) :: FLOAT", "The arccosine, in radians."),
    f(TRIGONOMETRIC, "asin(input :: FLOAT) :: FLOAT", "The arcsine, in radians."),
    f(TRIGONOMETRIC, "atan(input :: FLOAT) :: FLOAT", "The arctangent, in radians."),
    f(TRIGONOMETRIC, "atan2(y :: FLOAT, x :: FLOAT) :: FLOAT", "The arctangent of two coordinates, in radians."),
    f(TRIGONOMETRIC, "cos(input :: FLOAT) :: FLOAT", "The cosine of an angle in radians."),
    f(TRIGONOMETRIC, "cosh(input :: FLOAT) :: FLOAT", "The hyperbolic cosine."),
    f(TRIGONOMETRIC, "cot(input :: FLOAT) :: FLOAT", "The cotangent of an angle in radians."),
    f(TRIGONOMETRIC, "coth(input :: FLOAT) :: FLOAT", "The hyperbolic cotangent."),
    f(TRIGONOMETRIC, "degrees(input :: FLOAT) :: FLOAT", "Radians as degrees."),
    f(TRIGONOMETRIC, "haversin(input :: FLOAT) :: FLOAT", "Half the versine of an angle in radians."),
    f(TRIGONOMETRIC, "pi() :: FLOAT", "The number pi."),
    f(TRIGONOMETRIC, "radians(input :: FLOAT) :: FLOAT", "Degrees as radians."),
    f(TRIGONOMETRIC, "sin(input :: FLOAT) :: FLOAT", "The sine of an angle in radians."),
    f(TRIGONOMETRIC, "sinh(input :: FLOAT) :: FLOAT", "The hyperbolic sine."),
    f(TRIGONOMETRIC, "tan(input :: FLOAT) :: FLOAT", "The tangent of an angle in radians."),
    f(TRIGONOMETRIC, "tanh(input :: FLOAT) :: FLOAT", "The hyperbolic tangent."),
    // ── Text ────────────────────────────────────────────────────────────
    f(STRING, "btrim(input :: STRING, [trimCharacters :: STRING]) :: STRING", "A string without the white space, or the characters named, at both its ends."),
    f(STRING, "left(original :: STRING, length :: INTEGER) :: STRING", "The first characters of a string."),
    f(STRING, "lower(input :: STRING) :: STRING", "GQL's name for toLower()."),
    f(STRING, "ltrim(input :: STRING, [trimCharacters :: STRING]) :: STRING", "A string without the white space, or the characters named, at its beginning."),
    f(STRING, "normalize(input :: STRING, [normalForm :: STRING]) :: STRING", "A string in a Unicode normal form: NFC, or the one named."),
    f(STRING, "replace(original :: STRING, search :: STRING, replace :: STRING) :: STRING", "A string with each occurrence of another replaced."),
    f(STRING, "right(original :: STRING, length :: INTEGER) :: STRING", "The last characters of a string."),
    f(STRING, "rtrim(input :: STRING, [trimCharacters :: STRING]) :: STRING", "A string without the white space, or the characters named, at its end."),
    f(STRING, "split(original :: STRING, splitDelimiters :: STRING | LIST<STRING>) :: LIST<STRING>", "The parts of a string between its delimiters."),
    f(STRING, "substring(original :: STRING, start :: INTEGER, [length :: INTEGER]) :: STRING", "The characters of a string from a place, counted from 0."),
    f(STRING, "toLower(input :: STRING) :: STRING", "A string in lower case."),
    f(STRING, "toString(input :: ANY) :: STRING", "A number, a boolean, a temporal, a point or a string as text."),
    f(STRING, "toStringOrNull(input :: ANY) :: STRING", "The value as text, or null."),
    f(STRING, "toUpper(input :: STRING) :: STRING", "A string in upper case."),
    f(STRING, "trim(input :: STRING) :: STRING", "A string without the white space at both its ends; trim(LEADING 'x' FROM s) says which and where."),
    f(STRING, "upper(input :: STRING) :: STRING", "GQL's name for toUpper()."),
    // ── Points ──────────────────────────────────────────────────────────
    f(SPATIAL, "point(input :: MAP) :: POINT", "A point from its coordinates."),
    f(SPATIAL, "point.distance(from :: POINT, to :: POINT) :: FLOAT", "How far two points of one coordinate system are apart."),
    f(SPATIAL, "point.withinBBox(point :: POINT, lowerLeft :: POINT, upperRight :: POINT) :: BOOLEAN", "Whether a point is in the box between two others."),
    // ── Dates and times ─────────────────────────────────────────────────
    f(TEMPORAL, "date([input :: ANY]) :: DATE", "A date: today's, or from a string, a map or a temporal."),
    f(TEMPORAL, "date.realtime([timezone :: STRING]) :: DATE", "The current date."),
    f(TEMPORAL, "date.statement([timezone :: STRING]) :: DATE", "The current date, one for the whole statement."),
    f(TEMPORAL, "date.transaction([timezone :: STRING]) :: DATE", "The current date."),
    f(TEMPORAL, "date.truncate(unit :: STRING, input :: ANY, [fields :: MAP]) :: DATE", "A date cut down to a unit."),
    f(TEMPORAL, "datetime([input :: ANY]) :: ZONED DATETIME", "A date and time with its zone: the current one, or from a string, a map or a temporal."),
    f(TEMPORAL, "datetime.fromEpoch(seconds :: INTEGER | FLOAT, nanoseconds :: INTEGER | FLOAT) :: ZONED DATETIME", "The date and time so many seconds and nanoseconds after 1970 began in UTC."),
    f(TEMPORAL, "datetime.fromEpochMillis(milliseconds :: INTEGER | FLOAT) :: ZONED DATETIME", "The date and time so many milliseconds after 1970 began in UTC."),
    f(TEMPORAL, "datetime.realtime([timezone :: STRING]) :: ZONED DATETIME", "The current date and time."),
    f(TEMPORAL, "datetime.statement([timezone :: STRING]) :: ZONED DATETIME", "The current date and time, one for the whole statement."),
    f(TEMPORAL, "datetime.transaction([timezone :: STRING]) :: ZONED DATETIME", "The current date and time."),
    f(TEMPORAL, "datetime.truncate(unit :: STRING, input :: ANY, [fields :: MAP]) :: ZONED DATETIME", "A date and time cut down to a unit."),
    f(TEMPORAL, "duration(input :: ANY) :: DURATION", "A duration from a string or a map."),
    f(TEMPORAL, "duration.between(from :: ANY, to :: ANY) :: DURATION", "The duration between two temporals."),
    f(TEMPORAL, "duration.inDays(from :: ANY, to :: ANY) :: DURATION", "The duration between two temporals, in whole days."),
    f(TEMPORAL, "duration.inMonths(from :: ANY, to :: ANY) :: DURATION", "The duration between two temporals, in whole months."),
    f(TEMPORAL, "duration.inSeconds(from :: ANY, to :: ANY) :: DURATION", "The duration between two temporals, in seconds."),
    f(TEMPORAL, "localdatetime([input :: ANY]) :: LOCAL DATETIME", "A date and time without a zone: the current one, or from a string, a map or a temporal."),
    f(TEMPORAL, "localdatetime.realtime([timezone :: STRING]) :: LOCAL DATETIME", "The current date and time, without its zone."),
    f(TEMPORAL, "localdatetime.statement([timezone :: STRING]) :: LOCAL DATETIME", "The current date and time, without its zone, one for the whole statement."),
    f(TEMPORAL, "localdatetime.transaction([timezone :: STRING]) :: LOCAL DATETIME", "The current date and time, without its zone."),
    f(TEMPORAL, "localdatetime.truncate(unit :: STRING, input :: ANY, [fields :: MAP]) :: LOCAL DATETIME", "A date and time without a zone, cut down to a unit."),
    f(TEMPORAL, "localtime([input :: ANY]) :: LOCAL TIME", "A time of day without a zone: the current one, or from a string, a map or a temporal."),
    f(TEMPORAL, "localtime.realtime([timezone :: STRING]) :: LOCAL TIME", "The current time of day, without its zone."),
    f(TEMPORAL, "localtime.statement([timezone :: STRING]) :: LOCAL TIME", "The current time of day, without its zone, one for the whole statement."),
    f(TEMPORAL, "localtime.transaction([timezone :: STRING]) :: LOCAL TIME", "The current time of day, without its zone."),
    f(TEMPORAL, "localtime.truncate(unit :: STRING, input :: ANY, [fields :: MAP]) :: LOCAL TIME", "A time of day without a zone, cut down to a unit."),
    f(TEMPORAL, "time([input :: ANY]) :: ZONED TIME", "A time of day with its zone: the current one, or from a string, a map or a temporal."),
    f(TEMPORAL, "time.realtime([timezone :: STRING]) :: ZONED TIME", "The current time of day."),
    f(TEMPORAL, "time.statement([timezone :: STRING]) :: ZONED TIME", "The current time of day, one for the whole statement."),
    f(TEMPORAL, "time.transaction([timezone :: STRING]) :: ZONED TIME", "The current time of day."),
    f(TEMPORAL, "time.truncate(unit :: STRING, input :: ANY, [fields :: MAP]) :: ZONED TIME", "A time of day cut down to a unit."),
    // ── Vectors ─────────────────────────────────────────────────────────
    f(VECTOR, "vector(vectorValue :: STRING | LIST<INTEGER | FLOAT>, dimension :: INTEGER, coordinateType :: KEYWORD) :: VECTOR", "A vector from a list of numbers or a string, of a dimension and a type of coordinate."),
    f(VECTOR, "vector.similarity.cosine(a :: VECTOR | LIST<INTEGER | FLOAT>, b :: VECTOR | LIST<INTEGER | FLOAT>) :: FLOAT", "How alike two vectors are by their angle, from 0 to 1."),
    f(VECTOR, "vector.similarity.euclidean(a :: VECTOR | LIST<INTEGER | FLOAT>, b :: VECTOR | LIST<INTEGER | FLOAT>) :: FLOAT", "How alike two vectors are by their distance, from 0 to 1."),
    f(VECTOR, "vector_dimension_count(vector :: VECTOR) :: INTEGER", "The number of coordinates of a vector."),
    f(VECTOR, "vector_distance(vector1 :: VECTOR, vector2 :: VECTOR, metric :: KEYWORD) :: FLOAT", "The distance of two vectors by a metric: EUCLIDEAN, EUCLIDEAN_SQUARED, MANHATTAN, COSINE, DOT or HAMMING."),
    f(VECTOR, "vector_norm(vector :: VECTOR, metric :: KEYWORD) :: FLOAT", "The distance of a vector from the origin: EUCLIDEAN or MANHATTAN."),
    // ── Engram's own ────────────────────────────────────────────────────
    f(ENGRAM, "ai.text.embed(resource :: STRING, provider :: STRING, [configuration :: MAP]) :: VECTOR", "A text as a vector, by an embedding provider this database was given."),
    f(ENGRAM, "engram.bits.and(a :: INTEGER | LIST<INTEGER>, b :: INTEGER | LIST<INTEGER>) :: INTEGER | LIST<INTEGER>", "The bits set in both words, or in both of each pair of two lists."),
    f(ENGRAM, "engram.bits.or(a :: INTEGER | LIST<INTEGER>, b :: INTEGER | LIST<INTEGER>) :: INTEGER | LIST<INTEGER>", "The bits set in either word, or in either of each pair of two lists."),
    f(ENGRAM, "engram.bits.popcount(x :: INTEGER | LIST<INTEGER>) :: INTEGER", "How many bits are set in a word, or in a list of them."),
    f(ENGRAM, "engram.bits.xor(a :: INTEGER | LIST<INTEGER>, b :: INTEGER | LIST<INTEGER>) :: INTEGER | LIST<INTEGER>", "The bits set in one of two words, or in one of each pair of two lists."),
    f(ENGRAM, "engram.matrix(rows :: LIST<ANY>, dimension :: INTEGER, codes :: KEYWORD) :: MATRIX", "A matrix from a list of vectors of one dimension."),
    f(ENGRAM, "engram.matrix.dimension(matrix :: MATRIX) :: INTEGER", "The number of columns of a matrix."),
    f(ENGRAM, "engram.matrix.rows(matrix :: MATRIX) :: INTEGER", "The number of rows of a matrix."),
    f(ENGRAM, "engram.matrix.toList(matrix :: MATRIX) :: LIST<LIST<FLOAT>>", "The rows of a matrix as lists of floats."),
    f(ENGRAM, "engram.maxsim(query :: MATRIX | LIST<ANY>, document :: MATRIX | LIST<ANY>) :: FLOAT", "The sum, over the query's rows, of the greatest dot product with a row of the document."),
    f(ENGRAM, "engram.maxsim.normalized(query :: MATRIX | LIST<ANY>, document :: MATRIX | LIST<ANY>) :: FLOAT", "engram.maxsim() over the number of the query's rows."),
    f(ENGRAM, "engram.sparse(terms :: MAP | LIST<INTEGER>, [weights :: LIST<FLOAT>]) :: SPARSE", "A sparse vector, from a map of weights by term or from two lists."),
    f(ENGRAM, "engram.sparse.dot(a :: SPARSE | MAP, b :: SPARSE | MAP) :: FLOAT", "The sum of the products of the weights two sparse vectors share a term for."),
    f(ENGRAM, "engram.sparse.toMap(sparse :: SPARSE) :: MAP", "A sparse vector as a map of weights by term."),
    // ── APOC's, which are built in here ─────────────────────────────────
    f(APOC, "apoc.any.properties(object :: ANY, [keys :: LIST<STRING>]) :: MAP", "The properties of a node, a relationship or a map, or those of them that are named."),
    f(APOC, "apoc.coll.avg(coll :: LIST<INTEGER | FLOAT>) :: FLOAT", "The average of the numbers of a list."),
    f(APOC, "apoc.coll.contains(coll :: LIST<ANY>, value :: ANY) :: BOOLEAN", "Whether a value is in a list."),
    f(APOC, "apoc.coll.flatten(coll :: LIST<ANY>, [recursive :: BOOLEAN]) :: LIST<ANY>", "The elements of the lists in a list, one level or all of them."),
    f(APOC, "apoc.coll.frequencies(coll :: LIST<ANY>) :: LIST<MAP>", "The values of a list, each with how often it is there."),
    f(APOC, "apoc.coll.indexOf(coll :: LIST<ANY>, value :: ANY) :: INTEGER", "The first place of a value in a list, counted from 0, or -1."),
    f(APOC, "apoc.coll.intersection(list1 :: LIST<ANY>, list2 :: LIST<ANY>) :: LIST<ANY>", "The values that are in both lists, each once."),
    f(APOC, "apoc.coll.max(values :: LIST<ANY>) :: ANY", "The greatest value of a list."),
    f(APOC, "apoc.coll.min(values :: LIST<ANY>) :: ANY", "The least value of a list."),
    f(APOC, "apoc.coll.pairs(list :: LIST<ANY>) :: LIST<LIST<ANY>>", "Each element of a list with the one after it, and the last with null."),
    f(APOC, "apoc.coll.sort(coll :: LIST<ANY>) :: LIST<ANY>", "The values of a list in order."),
    f(APOC, "apoc.coll.subtract(list1 :: LIST<ANY>, list2 :: LIST<ANY>) :: LIST<ANY>", "The values that are in the first list and not in the second, each once."),
    f(APOC, "apoc.coll.sum(coll :: LIST<INTEGER | FLOAT>) :: FLOAT", "The sum of the numbers of a list."),
    f(APOC, "apoc.coll.toSet(coll :: LIST<ANY>) :: LIST<ANY>", "The values of a list, each once."),
    f(APOC, "apoc.coll.union(list1 :: LIST<ANY>, list2 :: LIST<ANY>) :: LIST<ANY>", "The values that are in either list, each once."),
    f(APOC, "apoc.coll.zip(list1 :: LIST<ANY>, list2 :: LIST<ANY>) :: LIST<LIST<ANY>>", "The elements of two lists, in pairs."),
    f(APOC, "apoc.convert.fromJsonList(list :: STRING) :: LIST<ANY>", "A JSON array as a list."),
    f(APOC, "apoc.convert.fromJsonMap(map :: STRING) :: MAP", "A JSON object as a map."),
    f(APOC, "apoc.convert.toJson(value :: ANY) :: STRING", "A value as JSON."),
    f(APOC, "apoc.create.uuid() :: STRING", "A random UUID, another for each call."),
    f(APOC, "apoc.date.currentTimestamp() :: INTEGER", "The statement's time, in milliseconds since 1970 in UTC."),
    f(APOC, "apoc.date.format(time :: INTEGER, [unit :: STRING], [format :: STRING], [timezone :: STRING]) :: STRING", "A count of units since 1970 as text, by a pattern of Java's."),
    f(APOC, "apoc.date.parse(time :: STRING, [unit :: STRING], [format :: STRING], [timezone :: STRING]) :: INTEGER", "A text read by a pattern of Java's, as a count of units since 1970."),
    f(APOC, "apoc.label.exists(node :: NODE, label :: STRING) :: BOOLEAN", "Whether a node has a label."),
    f(APOC, "apoc.map.fromLists(keys :: LIST<STRING>, values :: LIST<ANY>) :: MAP", "A map from a list of names and one of values."),
    f(APOC, "apoc.map.fromPairs(pairs :: LIST<LIST<ANY>>) :: MAP", "A map from a list of pairs."),
    f(APOC, "apoc.map.groupBy(values :: LIST<ANY>, key :: STRING) :: MAP", "The maps, nodes and relationships of a list by the value each has under a name."),
    f(APOC, "apoc.map.merge(map1 :: MAP, map2 :: MAP) :: MAP", "The entries of two maps, those of the second before those of the first."),
    f(APOC, "apoc.map.mergeList(maps :: LIST<MAP>) :: MAP", "The entries of the maps of a list, those of a later one before those of an earlier."),
    f(APOC, "apoc.map.removeKey(map :: MAP, key :: STRING, [config :: MAP]) :: MAP", "A map without an entry."),
    f(APOC, "apoc.map.removeKeys(map :: MAP, keys :: LIST<STRING>, [config :: MAP]) :: MAP", "A map without some entries."),
    f(APOC, "apoc.map.setKey(map :: MAP, key :: STRING, value :: ANY) :: MAP", "A map with an entry given."),
    f(APOC, "apoc.map.submap(map :: MAP, keys :: LIST<STRING>, [values :: LIST<ANY>], [fail :: BOOLEAN]) :: MAP", "The entries of a map that are named."),
    f(APOC, "apoc.map.values(map :: MAP, [keys :: LIST<STRING>], [addNullsForMissing :: BOOLEAN]) :: LIST<ANY>", "The values a map has under the names given."),
    f(APOC, "apoc.node.degree(node :: NODE, [relTypes :: STRING]) :: INTEGER", "How many relationships a node has, of all types or of those named."),
    f(APOC, "apoc.node.degree.in(node :: NODE, [relTypes :: STRING]) :: INTEGER", "How many relationships end at a node."),
    f(APOC, "apoc.node.degree.out(node :: NODE, [relTypes :: STRING]) :: INTEGER", "How many relationships begin at a node."),
    f(APOC, "apoc.number.format(number :: INTEGER | FLOAT, [pattern :: STRING], [language :: STRING]) :: STRING", "A number as text, by a pattern of Java's."),
    f(APOC, "apoc.text.capitalize(text :: STRING) :: STRING", "A text with its first letter in upper case."),
    f(APOC, "apoc.text.clean(text :: STRING) :: STRING", "A text of its letters and digits alone, in lower case."),
    f(APOC, "apoc.text.join(texts :: LIST<STRING>, delimiter :: STRING) :: STRING", "The texts of a list with a delimiter between them."),
    f(APOC, "apoc.text.regexGroups(text :: STRING, regex :: STRING) :: LIST<LIST<STRING>>", "The matches of a regular expression in a text, each with its groups."),
    f(APOC, "apoc.text.replace(text :: STRING, regex :: STRING, replacement :: STRING) :: STRING", "A text with each match of a regular expression replaced."),
    f(APOC, "apoc.text.split(text :: STRING, regex :: STRING, [limit :: INTEGER]) :: LIST<STRING>", "The parts of a text between the matches of a regular expression."),
    f(APOC, "apoc.util.sha256(values :: LIST<ANY>) :: STRING", "The SHA-256 of the values of a list as text, in hexadecimal."),
];
