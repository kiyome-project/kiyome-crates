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

use std::collections::HashMap;
use std::fmt;

use regex::{Regex, RegexBuilder};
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
/// The compiled-size limit of one regular expression, in bytes.
const REGEX_SIZE_LIMIT: usize = 256 * 1024;

/// A parsed filter expression.
#[derive(Debug, Clone)]
pub struct Filter {
    expr: Expr,
    regexes: HashMap<String, Regex>,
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
    /// never hidden.
    ///
    /// # Errors
    /// [`FilterError::Eval`] when a match does not apply to its field's
    /// type, or its value does not parse as that type;
    /// [`FilterError::UnknownField`] for a selector whose first part is
    /// not among [`Filter::with_fields`]'s fields.
    pub fn matches(&self, item: &Value) -> Result<bool, FilterError> {
        self.eval(&self.expr, item)
    }

    fn eval(&self, expr: &Expr, item: &Value) -> Result<bool, FilterError> {
        match expr {
            Expr::And(a, b) => {
                let (a, b) = (self.eval(a, item)?, self.eval(b, item)?);
                Ok(a && b)
            }
            Expr::Or(a, b) => {
                let (a, b) = (self.eval(a, item)?, self.eval(b, item)?);
                Ok(a || b)
            }
            Expr::Not(e) => self.eval(e, item).map(|v| !v),
            Expr::Match {
                selector,
                op,
                value,
            } => {
                if let Some(fields) = self.fields
                    && !selector
                        .first()
                        .is_some_and(|first| fields.contains(&first.as_str()))
                {
                    return Err(FilterError::UnknownField(selector.clone()));
                }
                let field = selector
                    .iter()
                    .try_fold(item, |v, seg| v.get(seg.as_str()))
                    .filter(|v| !v.is_null());
                let value = value.as_deref().unwrap_or_default();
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
        }
    }

    /// Whether the string `field` has a match of the regex `pattern`.
    fn search(&self, field: Option<&Value>, pattern: &str) -> Result<bool, &'static str> {
        match field {
            None => Ok(false),
            Some(Value::String(s)) => {
                Ok(self.regexes.get(pattern).is_some_and(|re| re.is_match(s)))
            }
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
/// # Errors
/// [`FilterError::Parse`] when it is not an expression, or a `matches`
/// value is not a regular expression.
pub fn parse(src: &str) -> Result<Filter, FilterError> {
    let tokens = tokenize(src)?;
    let mut p = Parser {
        tokens,
        pos: 0,
        end: src.len(),
        regexes: HashMap::new(),
        depth: 0,
        terms: 0,
    };
    let expr = p.or()?;
    if let Some(t) = p.tokens.get(p.pos) {
        return Err(parse_error(t.at, "unexpected token"));
    }
    Ok(Filter {
        expr,
        regexes: p.regexes,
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
    /// Open parentheses and `not`s around the current position.
    depth: usize,
    /// Matches read so far.
    terms: usize,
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
            return self.matching();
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
        // Each match deepens a chain of `and`/`or` by one level.
        if self.terms == MAX_TERMS {
            return Err(parse_error(self.at(), "filter has too many terms"));
        }
        self.terms += 1;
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
            let re = RegexBuilder::new(&value)
                .size_limit(REGEX_SIZE_LIMIT)
                .dfa_size_limit(REGEX_SIZE_LIMIT)
                .build()
                .map_err(|e| parse_error(at, &e.to_string()))?;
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
