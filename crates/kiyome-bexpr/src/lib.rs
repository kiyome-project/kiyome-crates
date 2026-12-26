//! Filter expressions for the list routes (API-005; go-bexpr README and the
//! Nomad "Filtering" docs; jobs HTTP API plan Q32, Q33).
//!
//! [`parse`] reads an expression: matches combined with `and`, `or`, `not`
//! and parentheses (`not` binds tightest, then `and`, then `or`). A match
//! is one of `S == V`, `S != V`, `S is empty`, `S is not empty`, `V in S`,
//! `V not in S`, `S contains V`, `S not contains V`, `S matches V` and
//! `S not matches V`, with a selector `S` (identifiers joined by `.` or
//! followed by `["key"]`) and a value `V` (a double-quoted string with `\"`
//! and `\\` escapes, a backtick raw string, or a bare word, which may hold
//! `[`). Identifiers are Unicode letters, digits and `_`. Keywords are
//! lowercase; a field may be named like one (`not` is a field's name or
//! value when `==`, `!=`, `is [not] empty` or `[not] in` follows). Numbers
//! compare as integers when both sides are, else as floats. A `matches`
//! value is a regular expression, compiled here.
//!
//! A filter [`Filter::with_fields`] the known fields of the listed type
//! ([`fields_of`]) refuses a selector whose first part is none of them
//! (plan Q132): the reference's evaluator finds no such struct field. A
//! known field that an item leaves out (an `omitempty` key) has no value.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;

// Not the ones for `str`: these start again one byte later for each empty match inside a
// character, and then a search takes quadratic time.
use regex::bytes::{Regex, RegexBuilder};
use serde::de::{self, DeserializeOwned, Deserializer, Visitor};
use serde_json::Value;

/// The deepest nesting of parentheses and `not` a filter may have
/// (deeper ones would overflow a worker's stack).
pub const MAX_DEPTH: usize = 64;
/// The most matches a filter may combine (each deepens its `and`/`or`
/// chain by one level).
pub const MAX_TERMS: usize = 256;
/// The most distinct regular expressions a filter may compile.
pub const MAX_REGEXES: usize = 16;
/// The compiled-size limit of one regular expression under [`parse`], and
/// the size of the cache of one that runs, in bytes.
///
/// The cache is this large under any limit: with one of 32 KiB, some patterns
/// of that size take five times as long.
const REGEX_SIZE_LIMIT: usize = 256 * 1024;
/// A compiled-size limit for [`parse_limited`], in bytes, for filters of
/// clients that are not trusted.
///
/// One search takes time in proportion to the text: with the slowest patterns
/// found that fit, some 10 s for each MiB. [`Filter::matches_while`] cannot stop
/// inside one search.
///
/// `^\pL$` needs 43 KiB and `^.{1,64}$` 66 KiB; a pattern with `\B` needs 1 KiB
/// for it.
pub const SMALL_REGEX: usize = 68 * 1024;

/// What a set that can be nearly all of Unicode counts as in [`WORK_MAX`], such
/// as `\p{Any}`.
const WIDE: u32 = 1 << 18;
/// The most work of all regular expressions of one [`parse_limited`], in code
/// points: with `(?i)` the crate `regex` looks up the other case of each one of
/// each set, before it knows any size. The slowest filters of 64 KiB found take
/// up to 0.3 s, such as 16 terms of `(?i)` and 485 `\d`; without this limit one
/// took 43 s.
const WORK_MAX: u32 = 16 * WIDE;
/// What a byte of a pattern counts as: without sets the slowest patterns, such
/// as many `a?`, take 4 ms for 1 KiB, whatever their size limit.
const WORK_BYTE: u32 = WIDE >> 10;

/// A parsed filter expression.
#[derive(Debug, Clone)]
pub struct Filter {
    expr: Expr,
    regexes: HashMap<String, Regex>,
    /// For each match, in the order of the expression, the position of the
    /// first one equal to it: its own, or an earlier one.
    first: Vec<usize>,
    fields: Option<&'static [&'static str]>,
}

/// The expression tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    /// Both sides hold.
    And(Box<Expr>, Box<Expr>),
    /// Either side holds.
    Or(Box<Expr>, Box<Expr>),
    /// The inner expression does not hold.
    Not(Box<Expr>),
    /// One match: the selector, the operator and the value (none for the
    /// emptiness tests). `V in S` keeps `S` as the selector.
    Match {
        /// The selector's path.
        selector: Vec<String>,
        /// The operator.
        op: Op,
        /// The value.
        value: Option<String>,
    },
}

/// A match operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs, reason = "each variant names its operator")]
pub enum Op {
    Equal,
    NotEqual,
    IsEmpty,
    IsNotEmpty,
    In,
    NotIn,
    Contains,
    NotContains,
    Matches,
    NotMatches,
}

/// Why a filter does not parse or cannot be evaluated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterError {
    /// The expression does not parse; `at` is the byte offset.
    Parse {
        /// Where, as a byte offset into the expression.
        at: usize,
        /// What is wrong.
        message: String,
    },
    /// A match cannot be evaluated on an item.
    Eval {
        /// The selector, as written with dots.
        selector: String,
        /// What is wrong.
        message: String,
    },
    /// The selector's first part is no field of the listed type; the
    /// selector as written, by part.
    UnknownField(Vec<String>),
}

impl fmt::Display for FilterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse { at, message } => write!(f, "{message} at {at}"),
            Self::Eval { selector, message } => write!(f, "{selector}: {message}"),
            Self::UnknownField(selector) => write!(
                f,
                "{}: unknown field {}",
                selector.join("/"),
                selector.first().map_or("", String::as_str)
            ),
        }
    }
}

impl std::error::Error for FilterError {}

impl Filter {
    /// The expression tree.
    #[must_use]
    pub fn expr(&self) -> &Expr {
        &self.expr
    }

    /// This filter, knowing that the listed items have only `fields`
    /// (module docs).
    #[must_use]
    pub fn with_fields(self, fields: &'static [&'static str]) -> Self {
        Self {
            fields: Some(fields),
            ..self
        }
    }

    /// Whether `item` (the JSON object a route answers) matches (plan
    /// Q33). Both sides of `and` and `or` are evaluated, so an error is
    /// never hidden. Equal matches (the same selector, operator and value)
    /// are evaluated once.
    ///
    /// # Errors
    /// [`FilterError::Eval`] when a match does not apply to its field's
    /// type, or its value does not parse as that type;
    /// [`FilterError::UnknownField`] for a selector whose first part is
    /// not among [`Filter::with_fields`]'s fields.
    pub fn matches(&self, item: &Value) -> Result<bool, FilterError> {
        let matched = self.matches_while(item, || true)?;
        Ok(matched == Some(true))
    }

    /// [`Filter::matches`] for as long as `go_on` says so: it is asked before
    /// each distinct match, and `None` is the answer once it says `false`.
    /// One match is not interrupted; a slow regular expression over a long
    /// text is what takes time ([`SMALL_REGEX`]).
    ///
    /// # Errors
    /// As [`Filter::matches`], for the matches evaluated until then.
    pub fn matches_while(
        &self,
        item: &Value,
        mut go_on: impl FnMut() -> bool,
    ) -> Result<Option<bool>, FilterError> {
        let mut done = Vec::with_capacity(self.first.len());
        match self.eval(&self.expr, item, &mut go_on, &mut done) {
            Ok(matched) => Ok(Some(matched)),
            Err(None) => Ok(None),
            Err(Some(e)) => Err(e),
        }
    }

    /// Evaluates `expr`; `done` has the results of the matches before it, in
    /// the order of the expression. The error is `None` when `go_on` ended it.
    fn eval(
        &self,
        expr: &Expr,
        item: &Value,
        go_on: &mut dyn FnMut() -> bool,
        done: &mut Vec<bool>,
    ) -> Result<bool, Option<FilterError>> {
        match expr {
            Expr::And(a, b) => {
                let (a, b) = (
                    self.eval(a, item, go_on, done)?,
                    self.eval(b, item, go_on, done)?,
                );
                Ok(a && b)
            }
            Expr::Or(a, b) => {
                let (a, b) = (
                    self.eval(a, item, go_on, done)?,
                    self.eval(b, item, go_on, done)?,
                );
                Ok(a || b)
            }
            Expr::Not(e) => self.eval(e, item, go_on, done).map(|v| !v),
            Expr::Match {
                selector,
                op,
                value,
            } => {
                let first = self.first.get(done.len()).and_then(|&n| done.get(n));
                let holds = match first {
                    Some(&holds) => holds,
                    None if go_on() => self.holds(selector, *op, value.as_deref(), item)?,
                    None => return Err(None),
                };
                done.push(holds);
                Ok(holds)
            }
        }
    }

    /// Whether the match `selector` `op` `value` holds for `item`.
    fn holds(
        &self,
        selector: &[String],
        op: Op,
        value: Option<&str>,
        item: &Value,
    ) -> Result<bool, FilterError> {
        if let Some(fields) = self.fields
            && !selector
                .first()
                .is_some_and(|first| fields.contains(&first.as_str()))
        {
            return Err(FilterError::UnknownField(selector.to_vec()));
        }
        let field = selector
            .iter()
            .try_fold(item, |v, seg| v.get(seg.as_str()))
            .filter(|v| !v.is_null());
        let value = value.unwrap_or_default();
        let fail = |message: &str| FilterError::Eval {
            selector: selector.join("."),
            message: message.to_owned(),
        };
        match op {
            Op::Equal => equal(field, value).map_err(fail),
            Op::NotEqual => equal(field, value).map(|v| !v).map_err(fail),
            Op::IsEmpty => Ok(empty(field)),
            Op::IsNotEmpty => Ok(!empty(field)),
            Op::In | Op::Contains => contains(field, value).map_err(fail),
            Op::NotIn | Op::NotContains => contains(field, value).map(|v| !v).map_err(fail),
            Op::Matches => self.search(field, value).map_err(fail),
            Op::NotMatches => self.search(field, value).map(|v| !v).map_err(fail),
        }
    }

    /// Whether the string `field` has a match of the regex `pattern`.
    fn search(&self, field: Option<&Value>, pattern: &str) -> Result<bool, &'static str> {
        match field {
            None => Ok(false),
            Some(Value::String(s)) => Ok(self
                .regexes
                .get(pattern)
                .is_some_and(|re| re.is_match(s.as_bytes()))),
            Some(_) => Err("matches needs a string"),
        }
    }
}

/// `field == value` by the field's type (plan Q33); no value equals
/// nothing.
fn equal(field: Option<&Value>, value: &str) -> Result<bool, &'static str> {
    match field {
        None => Ok(false),
        Some(Value::String(s)) => Ok(s == value),
        Some(Value::Number(n)) => number_equal(n, value),
        Some(Value::Bool(b)) => match value {
            "true" => Ok(*b),
            "false" => Ok(!*b),
            _ => Err("the value is not a bool"),
        },
        Some(_) => Err("== needs a string, number or bool"),
    }
}

/// `n == value`: as integers when both are, so integers beyond 2^53
/// compare exactly; else as floats.
fn number_equal(n: &serde_json::Number, value: &str) -> Result<bool, &'static str> {
    if let (Some(a), Ok(b)) = (n.as_i64(), value.parse::<i64>()) {
        return Ok(a == b);
    }
    if let (Some(a), Ok(b)) = (n.as_u64(), value.parse::<u64>()) {
        return Ok(a == b);
    }
    value
        .parse::<f64>()
        .map(|v| n.as_f64() == Some(v))
        .map_err(|_| "the value is not a number")
}

/// Whether `field` has no value or is an empty string, list or object.
fn empty(field: Option<&Value>) -> bool {
    match field {
        None => true,
        Some(Value::String(s)) => s.is_empty(),
        Some(Value::Array(a)) => a.is_empty(),
        Some(Value::Object(o)) => o.is_empty(),
        Some(_) => false,
    }
}

/// Whether the list `field` has an element equal to `value`, the object
/// the key `value`, or the string the substring `value`.
fn contains(field: Option<&Value>, value: &str) -> Result<bool, &'static str> {
    match field {
        None => Ok(false),
        Some(Value::Array(items)) => {
            for item in items {
                if equal(Some(item), value)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        Some(Value::Object(o)) => Ok(o.contains_key(value)),
        Some(Value::String(s)) => Ok(s.contains(value)),
        Some(_) => Err("in and contains need a list, map or string"),
    }
}

/// Parses `src` (module docs).
///
/// Not for filters of clients that are not trusted: one of 64 KiB can take some
/// 43 s to parse, where [`parse_limited`] takes up to 0.3 s. A match takes time in
/// proportion to the text, at the worst found 30 to 75 s for each MiB.
///
/// Regular expressions match the bytes of the text. This differs from
/// characters only without Unicode: `(?-u:\B)` also matches inside an `é`, and
/// `(?-u:\W)` is taken and matches one byte of it.
///
/// # Errors
/// [`FilterError::Parse`] when it is not an expression, or a `matches`
/// value is not a regular expression.
pub fn parse(src: &str) -> Result<Filter, FilterError> {
    parse_with(src, REGEX_SIZE_LIMIT, false)
}

/// [`parse`] with a limit on the compiled size of each regular expression, in
/// bytes ([`parse`] has 256 KiB, and [`SMALL_REGEX`] is less), and with regular
/// expressions read as Go's package `regexp` reads them, where [`parse`] has
/// the rules of the crate `regex`:
///
/// - `\d`, `\w`, `\s`, their capitals and `\b` know ASCII only;
/// - `[`, `&&`, `--` and `~~` in brackets are plain characters, and so is a `{`
///   that begins no repeat;
/// - `\Q…\E` is literal text, and `\<` is `<`;
/// - an unknown name (`[[:foo:]]`), a range to a class (`[+-\d]`), `\u0041` and
///   the flags `x`, `u` and `R` are refused.
///
/// `.`, `\pL` and `(?i)` know Unicode in both (unsu
/// `docs/protocol/http-api.md` §9.25, <https://pkg.go.dev/regexp/syntax>).
///
/// Differences that stay, found by comparing with Go 1.26.11 and 1.27.2, are
/// such as these. Taken here and refused by Go: a repeat of a repeat (`x**`),
/// more than 1000 repeats (`a{1001}`) and other names of properties
/// (`\p{Script=Greek}`, `\p{Latn}`, `\p{Dash}`).
/// Refused here and taken by Go: a `?` after `\Q\E`, a repeat after flags and
/// `\Q\E` (`a(?i)\Q\E*`) or after flags that follow such a repeat
/// (`a(?i)*(?i)*`), and `(?)`.
///
/// The regular expressions of one filter have a budget together, for the time
/// that they take to compile: 16 KiB of text without wide sets. Each `\p` takes
/// 1 KiB of it, and so do brackets with `\p`, `\D`, `\W`, `\S` or `[:^x:]`, for
/// each of them, or with ranges of 2^18 code points. So does `[^\W_]`, for which
/// `[[:alnum:]]` is the way out: it has no wide set.
///
/// This limits the parse only. A match takes time in proportion to the text and
/// to `regex_size`: at the worst found, some 10 s for each MiB with
/// [`SMALL_REGEX`] and 30 to 75 s with 256 KiB. With text from clients use
/// [`Filter::matches_while`] with a deadline.
///
/// # Errors
/// As [`parse`], also for a regular expression over a limit. What the error
/// shows of the expression is its translation for the crate `regex`.
pub fn parse_limited(src: &str, regex_size: usize) -> Result<Filter, FilterError> {
    parse_with(src, regex_size, true)
}

/// Compiles `pattern` as [`parse_limited`] does for a filter with this one, for use without a
/// filter.
///
/// Use it for `is_match` only: it matches the texts that Go's reading of `pattern` does, but where
/// a match begins, what is in its groups and their names can differ.
///
/// # Errors
/// [`FilterError::Parse`] with the message of [`parse_limited`], at 0.
pub fn compile(pattern: &str, regex_size: usize) -> Result<Regex, FilterError> {
    build(pattern, regex_size, Some(&mut 0)).map_err(|e| parse_error(0, &e))
}

/// Compiles `pattern`: one of Go if there is `work` to add to ([`from_go`]), else one of the
/// crate `regex`.
fn build(pattern: &str, regex_size: usize, work: Option<&mut u32>) -> Result<Regex, String> {
    let pattern = match work {
        Some(work) => Cow::Owned(from_go(pattern, work)?),
        None => Cow::Borrowed(pattern),
    };
    RegexBuilder::new(&pattern)
        .size_limit(regex_size)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| e.to_string())
}

/// The names Go has between `[:` and `:]`.
const CLASS_NAMES: [&str; 14] = [
    "alnum", "alpha", "ascii", "blank", "cntrl", "digit", "graph", "lower", "print", "punct",
    "space", "upper", "word", "xdigit",
];

/// The regular expression `pattern` of Go for the crate `regex`
/// ([`parse_limited`]).
///
/// Adds to `work` what the crate has to do for it ([`WORK_MAX`]), rather too
/// much than too little, and as if every pattern had `(?i)`.
fn from_go(pattern: &str, work: &mut u32) -> Result<String, &'static str> {
    let mut out = String::with_capacity(pattern.len());
    let bytes = u32::try_from(pattern.len()).unwrap_or(u32::MAX);
    add_work(work, bytes.saturating_mul(WORK_BYTE))?;
    // The length from the last `:]` on: with less left, there is none to find.
    let last_name = pattern
        .rfind(":]")
        .map_or(usize::MAX, |at| pattern.len() - at);
    // The groups that are open.
    let mut groups = 0_usize;
    // Where the flags directly before `rest`, such as `(?i)(?s)`, begin in `out`.
    let mut flags = None;
    let mut rest = pattern;
    while let Some(c) = rest.chars().next() {
        let flags_before = flags.take();
        if let Some(set) = take_set(&mut rest, work)? {
            out.push_str(&set);
        } else if let Some(text) = rest.strip_prefix(r"\Q") {
            let (text, after) = text.split_once(r"\E").unwrap_or((text, ""));
            // The `?` would be read with what is before the `\Q\E`, as in `a+?`.
            if text.is_empty() && after.starts_with('?') {
                return Err("missing argument to repetition operator: `?`");
            }
            out.push_str(&regex::escape(text));
            rest = after;
        } else if let Some((at, after)) = rest
            .split_at_checked(2)
            .filter(|(at, _)| [r"\A", r"\z", r"\b", r"\B"].contains(at))
        {
            // ASCII, as Go has it.
            out.push_str("(?-u:");
            out.push_str(at);
            out.push(')');
            rest = after;
        } else if c == '\\' {
            out.push_str(&take_char(&mut rest)?.0);
        } else if let Some(items) = rest.strip_prefix('[') {
            rest = items;
            take_brackets(&mut rest, &mut out, last_name, work)?;
        } else if rest.starts_with("(?") {
            let at = out.len();
            if take_flags(&mut rest, &mut out)? {
                flags = flags_before.or(Some(at));
            } else {
                groups += 1;
            }
        } else if let Some((at, (repeat, after))) = flags_before.zip(split_repeat(rest)) {
            // For Go it repeats what is before the flags. A `?` there could make another repeat
            // one that is not greedy; to be greedy or not makes no difference to a search.
            out.insert_str(at, if repeat == "?" { "{0,1}" } else { repeat });
            rest = after.strip_prefix('?').unwrap_or(after);
        } else {
            rest = rest.strip_prefix(c).unwrap_or_default();
            match c {
                '(' => groups += 1,
                ')' => groups = groups.checked_sub(1).ok_or("unexpected )")?,
                '{' if !is_repeat(rest) => out.push('\\'),
                _ => {}
            }
            out.push(c);
        }
    }
    if out.contains(r"\B") {
        // The empty match of `\B` between the bytes of an `é` is none: go from character to
        // character.
        out = format!(r"\A(?s:.)*?(?:{out})");
    }
    Ok(out)
}

/// Counts work that the crate `regex` has with a pattern.
fn add_work(work: &mut u32, more: u32) -> Result<(), &'static str> {
    *work = work.saturating_add(more);
    if *work > WORK_MAX {
        return Err("the filter's regular expressions are too long or have too many wide classes");
    }
    Ok(())
}

/// Takes the `(?` of a group with its flags or its name from the front of `rest`, and says whether
/// that was the whole group, as `(?i)` is.
fn take_flags(rest: &mut &str, out: &mut String) -> Result<bool, &'static str> {
    let group = rest.strip_prefix("(?").unwrap_or_default();
    let after = group.trim_start_matches(|c: char| c.is_ascii_alphabetic() || c == '-');
    let flags = group.strip_suffix(after).unwrap_or_default();
    *rest = after;
    if let Some(name) = after
        .strip_prefix('<')
        .filter(|_| matches!(flags, "" | "P"))
    {
        // The crate refuses a name that comes twice, and a search needs none. Not only a `(`: a
        // `?` after the name would begin another group, with flags that nobody checked.
        let end = name.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
        let after = end.strip_prefix('>').filter(|_| end.len() < name.len());
        *rest = after.ok_or("invalid named capture")?;
        out.push_str("(?:");
        return Ok(false);
    }
    // Flags that Go has not, or what is no flag, such as `\Q`.
    if flags.contains(['x', 'u', 'R']) || !after.starts_with([':', ')']) {
        return Err("invalid or unsupported Perl syntax");
    }
    out.push_str("(?");
    // The crate refuses a flag that comes twice; the last one counts.
    out.extend(
        flags
            .char_indices()
            .filter(|&(at, c)| c == '-' || flags.rfind(c) == Some(at))
            .map(|(_, c)| c),
    );
    let Some(after) = after.strip_prefix(')') else {
        return Ok(false);
    };
    *rest = after;
    out.push(')');
    Ok(true)
}

/// Splits the repeat off that `rest` begins with, without the `?` of one that is not greedy.
fn split_repeat(rest: &str) -> Option<(&str, &str)> {
    let end = match rest.split_at_checked(1)? {
        ("*" | "+" | "?", _) => 1,
        ("{", after) if is_repeat(after) => rest.find('}')? + 1,
        _ => return None,
    };
    rest.split_at_checked(end)
}

/// Whether `{` with `rest` after it is a repeat: `{2}`, `{2,}` or `{2,3}`, but
/// not `{02}`.
fn is_repeat(rest: &str) -> bool {
    fn after_number(text: &str) -> &str {
        text.strip_prefix('0')
            .unwrap_or_else(|| text.trim_start_matches(|c: char| c.is_ascii_digit()))
    }
    let min = after_number(rest);
    min.len() < rest.len()
        && min
            .strip_prefix(',')
            .map_or(min, after_number)
            .starts_with('}')
}

/// Takes the items of `[…]` and its end from the front of `rest`.
fn take_brackets(
    rest: &mut &str,
    out: &mut String,
    last_name: usize,
    work: &mut u32,
) -> Result<(), &'static str> {
    out.push('[');
    if let Some(items) = rest.strip_prefix('^') {
        out.push('^');
        *rest = items;
    }
    // Written after the sets: the crate sorts all that it has for each set it adds.
    let mut chars = String::new();
    // The code points, those of a set twice if it is there twice.
    let mut size = 0_u32;
    // A `]` is an item if it comes first.
    let mut first = true;
    while first || !rest.starts_with(']') {
        first = false;
        if let Some(set) = take_set(rest, work)? {
            if set.starts_with("[^") || set.starts_with('\\') {
                size = size.saturating_add(WIDE);
            }
            out.push_str(&set);
            continue;
        }
        let name = rest
            .strip_prefix("[:")
            .filter(|name| name.len() >= last_name)
            .and_then(|name| name.split_once(":]"));
        if let Some((name, after)) = name {
            if name.starts_with('^') {
                size = size.saturating_add(WIDE);
            }
            if !CLASS_NAMES.contains(&name.strip_prefix('^').unwrap_or(name)) {
                return Err("invalid character class range");
            }
            out.push_str("[:");
            out.push_str(name);
            out.push_str(":]");
            *rest = after;
            continue;
        }
        let (from, low) = take_char(rest)?;
        chars.push_str(&from);
        if let Some(to) = rest.strip_prefix('-').filter(|to| !to.starts_with(']')) {
            *rest = to;
            let (to, high) = take_char(rest)?;
            chars.push('-');
            chars.push_str(&to);
            size = size.saturating_add(high.saturating_sub(low).min(WIDE));
        }
    }
    *rest = rest.strip_prefix(']').unwrap_or_default();
    out.push_str(&chars);
    out.push(']');
    add_work(work, size)
}

/// Takes what is no single character, and the same in brackets and out of
/// them, from the front of `rest`.
fn take_set<'a>(rest: &mut &'a str, work: &mut u32) -> Result<Option<Cow<'a, str>>, &'static str> {
    let Some((go, after)) = rest.split_at_checked(2) else {
        return Ok(None);
    };
    let set = match go {
        r"\d" => "[0-9]",
        r"\D" => "[^0-9]",
        r"\w" => "[0-9A-Za-z_]",
        r"\W" => "[^0-9A-Za-z_]",
        r"\s" => r"[\t\n\f\r ]",
        r"\S" => r"[^\t\n\f\r ]",
        r"\p" | r"\P" => {
            let name = match after.strip_prefix('{') {
                Some(name) => name.find('}').map(|end| end + 2),
                None => Some(1),
            };
            let Some((set, after)) = name.and_then(|name| rest.split_at_checked(2 + name)) else {
                return Ok(None);
            };
            *rest = after;
            add_work(work, WIDE)?;
            // The crate has no `^` in a name: `\p{^L}` is `\P{L}`.
            let set = match set.get(2..).and_then(|name| name.strip_prefix("{^")) {
                Some(name) if go == r"\p" => format!(r"\P{{{name}").into(),
                Some(name) => format!(r"\p{{{name}").into(),
                None => set.into(),
            };
            return Ok(Some(set));
        }
        _ => return Ok(None),
    };
    *rest = after;
    Ok(Some(set.into()))
}

/// Takes one character, escaped or not, from the front of `rest`, and escapes
/// what the crate could read as more than that. The number is its code point, 0
/// for `\n` and the like, and for a code that the crate will refuse.
fn take_char(rest: &mut &str) -> Result<(String, u32), &'static str> {
    const INVALID: &str = "invalid escape sequence";
    let mut chars = rest.chars();
    let mut c = chars.next().ok_or("missing closing ]")?;
    if c == '\\' {
        c = chars
            .next()
            .ok_or("trailing backslash at end of expression")?;
        // An octal code; one digit but 0 is none.
        let digits = rest.bytes().skip(1).take(3);
        let digits = digits.map_while(|b| char::from(b).to_digit(8));
        let (len, point) = digits.fold((0, 0), |(len, point), digit| (len + 1, point * 8 + digit));
        if len > 1 || c == '0' {
            *rest = rest.get(1 + len..).unwrap_or_default();
            return Ok((format!(r"\x{{{point:x}}}"), point));
        }
        let code = match c {
            'a' | 'f' | 'n' | 'r' | 't' | 'v' => 2,
            'x' if chars.as_str().starts_with('{') => rest.find('}').ok_or(INVALID)? + 1,
            'x' => 4,
            _ if c.is_ascii() && !c.is_ascii_alphanumeric() => 0,
            _ => return Err(INVALID),
        };
        if code > 0 {
            let (code, after) = rest.split_at_checked(code).ok_or(INVALID)?;
            *rest = after;
            let hex = code.trim_start_matches(r"\x").trim_matches(['{', '}']);
            let point = u32::from_str_radix(hex, 16).unwrap_or_default();
            return Ok((code.to_owned(), point));
        }
    }
    *rest = chars.as_str();
    Ok((regex::escape(c.encode_utf8(&mut [0; 4])), c.into()))
}

fn parse_with(src: &str, regex_size: usize, go_regexes: bool) -> Result<Filter, FilterError> {
    let tokens = tokenize(src)?;
    let mut p = Parser {
        tokens,
        pos: 0,
        end: src.len(),
        regexes: HashMap::new(),
        regex_size,
        go_regexes,
        work: 0,
        depth: 0,
        terms: Vec::new(),
        first: Vec::new(),
    };
    let expr = p.or()?;
    if let Some(t) = p.tokens.get(p.pos) {
        return Err(parse_error(t.at, "unexpected token"));
    }
    Ok(Filter {
        expr,
        regexes: p.regexes,
        first: p.first,
        fields: None,
    })
}

/// The wire keys of the struct `T`, `omitempty` ones included: the field
/// names its `Deserialize` asks for. None for a type that is no struct.
#[must_use]
pub fn fields_of<T: DeserializeOwned>() -> &'static [&'static str] {
    let mut probe = FieldProbe(&[]);
    // The probe always refuses: only the names it saw count.
    let _ = T::deserialize(&mut probe);
    probe.0
}

/// A deserializer that records the field names a struct asks for.
struct FieldProbe(&'static [&'static str]);

impl<'de> Deserializer<'de> for &mut FieldProbe {
    type Error = de::value::Error;

    fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(de::Error::custom("no struct"))
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        fields: &'static [&'static str],
        _: V,
    ) -> Result<V::Value, Self::Error> {
        self.0 = fields;
        Err(de::Error::custom("probed"))
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map enum identifier ignored_any
    }
}

fn parse_error(at: usize, message: &str) -> FilterError {
    FilterError::Parse {
        at,
        message: message.to_owned(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    Open,
    Close,
    Equal,
    NotEqual,
    /// A quoted or raw string.
    Str(String),
    /// A bare word, with its selector path when it is a selector.
    Word(String, Option<Vec<String>>),
}

#[derive(Debug, Clone)]
struct Token {
    kind: Kind,
    at: usize,
}

fn tokenize(src: &str) -> Result<Vec<Token>, FilterError> {
    let mut tokens = Vec::new();
    let mut chars = src.char_indices().peekable();
    while let Some(&(at, c)) = chars.peek() {
        let kind = match c {
            c if c.is_whitespace() => {
                chars.next();
                continue;
            }
            '(' => {
                chars.next();
                Kind::Open
            }
            ')' => {
                chars.next();
                Kind::Close
            }
            '=' | '!' => {
                chars.next();
                match chars.next() {
                    Some((_, '=')) if c == '=' => Kind::Equal,
                    Some((_, '=')) => Kind::NotEqual,
                    _ => return Err(parse_error(at, "expected == or !=")),
                }
            }
            '"' | '`' => {
                chars.next();
                Kind::Str(string(&mut chars, at, c)?)
            }
            _ => word(&mut chars)?,
        };
        tokens.push(Token { kind, at });
    }
    Ok(tokens)
}

type Chars<'a> = std::iter::Peekable<std::str::CharIndices<'a>>;

/// A quoted (`"…"`, with `\"` and `\\`) or raw (`` `…` ``) string whose
/// opening `quote` at `at` was just read.
fn string(chars: &mut Chars<'_>, at: usize, quote: char) -> Result<String, FilterError> {
    let mut out = String::new();
    loop {
        match chars.next() {
            None => return Err(parse_error(at, "unterminated string")),
            Some((_, c)) if c == quote => return Ok(out),
            Some((i, '\\')) if quote == '"' => match chars.next() {
                Some((_, c @ ('"' | '\\'))) => out.push(c),
                _ => return Err(parse_error(i, "invalid escape")),
            },
            Some((_, c)) => out.push(c),
        }
    }
}

/// A bare word, up to whitespace, a parenthesis, a quote, `=` or `!`. It
/// is also a selector when its dotted segments are identifiers and each
/// `["key"]` closes a segment.
fn word(chars: &mut Chars<'_>) -> Result<Kind, FilterError> {
    let mut text = String::new();
    let mut segments: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut after_key = false;
    let mut valid = true;
    while let Some(&(at, c)) = chars.peek() {
        if c.is_whitespace() || matches!(c, '(' | ')' | '"' | '`' | '=' | '!') {
            break;
        }
        chars.next();
        text.push(c);
        match c {
            // A `[` not opening a quoted key is part of a bare value.
            '[' if chars.peek().map(|&(_, n)| n) != Some('"') => {
                valid = false;
                current.push(c);
            }
            '.' | '[' => {
                if !after_key {
                    valid &= is_ident(&current);
                    segments.push(std::mem::take(&mut current));
                }
                after_key = false;
                if c == '[' {
                    // The `"` after this one-byte `[` (the arm above).
                    chars.next();
                    let key = string(chars, at + 1, '"')?;
                    if chars.next().map(|(_, c)| c) != Some(']') {
                        return Err(parse_error(at, "expected ]"));
                    }
                    text.push('"');
                    text.push_str(&key);
                    text.push_str("\"]");
                    segments.push(key);
                    after_key = true;
                }
            }
            c => {
                // Nothing may follow a key but `.` or `[`.
                valid &= !after_key;
                current.push(c);
            }
        }
    }
    if !after_key {
        valid &= is_ident(&current);
        segments.push(current);
    }
    Ok(Kind::Word(text, valid.then_some(segments)))
}

fn is_ident(s: &str) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(|c| c.is_alphabetic() || c == '_')
        && chars.all(|c| c.is_alphanumeric() || c == '_')
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    end: usize,
    regexes: HashMap<String, Regex>,
    /// The compiled-size limit of one regular expression, in bytes.
    regex_size: usize,
    /// Whether a regular expression is one of Go ([`from_go`]).
    go_regexes: bool,
    /// The work of its regular expressions so far ([`WORK_MAX`]).
    work: u32,
    /// Open parentheses and `not`s around the current position.
    depth: usize,
    /// Matches read so far.
    terms: Vec<Expr>,
    /// [`Filter::first`] of them.
    first: Vec<usize>,
}

impl Parser {
    fn peek(&self) -> Option<&Kind> {
        self.tokens.get(self.pos).map(|t| &t.kind)
    }

    fn peek_at(&self, ahead: usize) -> Option<&Kind> {
        self.tokens.get(self.pos + ahead).map(|t| &t.kind)
    }

    fn at(&self) -> usize {
        self.tokens.get(self.pos).map_or(self.end, |t| t.at)
    }

    fn next(&mut self) -> Option<Kind> {
        let t = self.tokens.get(self.pos).map(|t| t.kind.clone());
        self.pos += 1;
        t
    }

    fn keyword(&self, ahead: usize, word: &str) -> bool {
        matches!(self.peek_at(ahead), Some(Kind::Word(w, _)) if w == word)
    }

    fn or(&mut self) -> Result<Expr, FilterError> {
        let mut left = self.and()?;
        while self.keyword(0, "or") {
            self.pos += 1;
            left = Expr::Or(Box::new(left), Box::new(self.and()?));
        }
        Ok(left)
    }

    fn and(&mut self) -> Result<Expr, FilterError> {
        let mut left = self.unary()?;
        while self.keyword(0, "and") {
            self.pos += 1;
            left = Expr::And(Box::new(left), Box::new(self.unary()?));
        }
        Ok(left)
    }

    /// Whether the `not` next is a field's name or the value of `not in`,
    /// not the operator: it is when `==`, `!=`, `is [not] empty` or
    /// `[not] in` follows.
    fn not_is_operand(&self) -> bool {
        matches!(self.peek_at(1), Some(Kind::Equal | Kind::NotEqual))
            || self.keyword(1, "in")
            || (self.keyword(1, "not") && self.keyword(2, "in"))
            || (self.keyword(1, "is")
                && (self.keyword(2, "empty")
                    || (self.keyword(2, "not") && self.keyword(3, "empty"))))
    }

    fn unary(&mut self) -> Result<Expr, FilterError> {
        let nested =
            (self.keyword(0, "not") && !self.not_is_operand()) || self.peek() == Some(&Kind::Open);
        if !nested {
            // Each match deepens a chain of `and`/`or` by one level.
            if self.terms.len() == MAX_TERMS {
                return Err(parse_error(self.at(), "filter has too many terms"));
            }
            let term = self.matching()?;
            let equal = self.terms.iter().position(|t| *t == term);
            self.first.push(equal.unwrap_or(self.terms.len()));
            self.terms.push(term.clone());
            return Ok(term);
        }
        // Parsing and evaluation recurse per level: bound them (a filter is
        // attacker-controlled input).
        if self.depth == MAX_DEPTH {
            return Err(parse_error(self.at(), "filter nested too deeply"));
        }
        self.depth += 1;
        let inner = self.nested();
        self.depth -= 1;
        inner
    }

    /// A `not` or a parenthesized expression, next.
    fn nested(&mut self) -> Result<Expr, FilterError> {
        self.pos += 1;
        if self.tokens.get(self.pos - 1).map(|t| &t.kind) != Some(&Kind::Open) {
            return Ok(Expr::Not(Box::new(self.unary()?)));
        }
        let inner = self.or()?;
        if self.peek() != Some(&Kind::Close) {
            return Err(parse_error(self.at(), "expected )"));
        }
        self.pos += 1;
        Ok(inner)
    }

    fn matching(&mut self) -> Result<Expr, FilterError> {
        // `V in S` / `V not in S`.
        let value_first =
            self.keyword(1, "in") || (self.keyword(1, "not") && self.keyword(2, "in"));
        if value_first {
            let value = self.value()?;
            let op = if self.keyword(0, "not") {
                self.pos += 2;
                Op::NotIn
            } else {
                self.pos += 1;
                Op::In
            };
            let selector = self.selector()?;
            return Ok(Expr::Match {
                selector,
                op,
                value: Some(value),
            });
        }
        let selector = self.selector()?;
        let at = self.at();
        let op = match self.next() {
            Some(Kind::Equal) => Op::Equal,
            Some(Kind::NotEqual) => Op::NotEqual,
            Some(Kind::Word(w, _)) => match w.as_str() {
                "contains" => Op::Contains,
                "matches" => Op::Matches,
                "is" => {
                    let negated = self.keyword(0, "not");
                    if negated {
                        self.pos += 1;
                    }
                    if !self.keyword(0, "empty") {
                        return Err(parse_error(self.at(), "expected empty"));
                    }
                    self.pos += 1;
                    let op = if negated { Op::IsNotEmpty } else { Op::IsEmpty };
                    return Ok(Expr::Match {
                        selector,
                        op,
                        value: None,
                    });
                }
                "not" if self.keyword(0, "contains") => {
                    self.pos += 1;
                    Op::NotContains
                }
                "not" if self.keyword(0, "matches") => {
                    self.pos += 1;
                    Op::NotMatches
                }
                _ => return Err(parse_error(at, "expected an operator")),
            },
            _ => return Err(parse_error(at, "expected an operator")),
        };
        let value = self.value()?;
        if matches!(op, Op::Matches | Op::NotMatches) && !self.regexes.contains_key(&value) {
            if self.regexes.len() == MAX_REGEXES {
                return Err(parse_error(
                    at,
                    &format!("filter has more than {MAX_REGEXES} distinct regular expressions"),
                ));
            }
            let work = self.go_regexes.then_some(&mut self.work);
            let re = build(&value, self.regex_size, work).map_err(|e| parse_error(at, &e))?;
            self.regexes.insert(value.clone(), re);
        }
        Ok(Expr::Match {
            selector,
            op,
            value: Some(value),
        })
    }

    fn selector(&mut self) -> Result<Vec<String>, FilterError> {
        let at = self.at();
        match self.next() {
            Some(Kind::Word(_, Some(path))) => Ok(path),
            _ => Err(parse_error(at, "expected a selector")),
        }
    }

    fn value(&mut self) -> Result<String, FilterError> {
        let at = self.at();
        match self.next() {
            Some(Kind::Str(s) | Kind::Word(s, _)) => Ok(s),
            _ => Err(parse_error(at, "expected a value")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // req: API-005, ARC-6 (an equal match takes the result of the first one)
    #[test]
    fn equal_matches_are_evaluated_once() {
        let filter =
            parse("Name matches a or Name == a or (Name matches a and not Name == a) or b in Name")
                .unwrap();
        assert_eq!(filter.first, [0, 1, 0, 1, 4]);

        // `Name matches a` again, after results that no item gives.
        let repeated = Filter {
            expr: parse("Name matches a").unwrap().expr,
            ..filter
        };
        let item = serde_json::json!({"Name": "b"});
        let mut done = vec![true, false];
        // The caller is not even asked for it, as it is for a first one.
        let mut stop = || false;
        let expr = &repeated.expr;
        assert_eq!(repeated.eval(expr, &item, &mut stop, &mut done), Ok(true));
        assert_eq!(
            repeated.eval(expr, &item, &mut stop, &mut Vec::new()),
            Err(None)
        );
        assert_eq!(done, [true, false, true]);
    }
}
