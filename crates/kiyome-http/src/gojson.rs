//! A request body read as Go's `json.Decoder.Decode` reads it, with the
//! decoder's error texts (`invalid character 'o' in literal null (expecting
//! 'u')`, `unexpected EOF`, `json: cannot unmarshal number into Go struct
//! field .Items.x of type string`), observed black-box.
//!
//! [`decode`] reads the first JSON value of the body and ignores what
//! follows it, as the decoder does. Objects keep their keys in order,
//! duplicates included (Go merges a repeated map key into the map). A
//! string's lone surrogates and invalid UTF-8 become U+FFFD (one for a
//! sequence cut short, where Go writes one for each of its bytes).
//!
//! Go's texts depend on its version. The syntax errors here are those of the
//! decoder before Go 1.27, compared with Go 1.27.2 built with
//! `GOEXPERIMENT=nojsonv2`, which brings that decoder back; no older Go was
//! run. [`unmarshal`] names no struct and [`element_unmarshal`] gives the
//! element's index, as recorded in ronin's `docs/protocol/http-api.md`; the
//! older decoder writes `Go struct field Request.Items of type string` for
//! both: [`older`] has its forms. [`ERR_EMPTY`],
//! [`ERR_VALUES`] and [`MAX_DEPTH`] are not Go's.

/// The text of an empty body. Go's decoder says `EOF`: a server that
/// answers that maps this one.
pub const ERR_EMPTY: &str = "Request body is empty";

/// The text of a body that ends inside its value.
pub const ERR_EOF: &str = "unexpected EOF";

/// The deepest nesting of arrays and objects read: deeper bodies are
/// refused before they exhaust the stack. Go's own limit is 10,000.
pub const MAX_DEPTH: usize = 1000;

/// The text of a body nested deeper than [`MAX_DEPTH`].
pub const ERR_DEPTH: &str = "exceeded max depth";

/// The text of a body with more values than [`decode_limited`] may read.
pub const ERR_VALUES: &str = "too many values";

/// A JSON value as the decoder saw it. Its `Debug` hides the values, which
/// may be secrets (SEC-004), but shows the keys of objects: do not log a body
/// whose keys are a user's.
#[derive(Clone, PartialEq, Eq)]
pub enum Node {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A number, as written.
    Number(String),
    /// A string, unescaped.
    String(String),
    /// An array.
    Array(Vec<Node>),
    /// An object: its members in order, duplicates kept.
    Object(Vec<(String, Node)>),
}

impl std::fmt::Debug for Node {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Array(items) => f.debug_list().entries(items).finish(),
            Self::Object(members) => f
                .debug_map()
                .entries(members.iter().map(|(k, v)| (k, v)))
                .finish(),
            other => f.write_str(other.kind()),
        }
    }
}

impl Node {
    /// The JSON kind Go names in a type error (`number`, `string`, …).
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool(_) => "bool",
            Self::Number(_) => "number",
            Self::String(_) => "string",
            Self::Array(_) => "array",
            Self::Object(_) => "object",
        }
    }
}

/// `c` as Go quotes a character in its scanner errors: `'x'`, `'\''`,
/// `'"'`, control characters escaped (`'\x01'`, `'\n'`).
fn quote(c: u8) -> String {
    let inner = match c {
        b'\'' => "\\'".to_owned(),
        b'"' => "\"".to_owned(),
        b'\\' => "\\\\".to_owned(),
        0x07 => "\\a".to_owned(),
        0x08 => "\\b".to_owned(),
        0x0c => "\\f".to_owned(),
        b'\n' => "\\n".to_owned(),
        b'\r' => "\\r".to_owned(),
        b'\t' => "\\t".to_owned(),
        0x0b => "\\v".to_owned(),
        c if c < 0x20 || c == 0x7f => format!("\\x{c:02x}"),
        c => char::from(c).to_string(),
    };
    format!("'{inner}'")
}

fn invalid(c: u8, context: &str) -> String {
    format!("invalid character {} {context}", quote(c))
}

/// Reads the first JSON value of `body` as Go's decoder does.
///
/// There is no limit on elements: the [`Node`] takes up to 64 times the size
/// of `body` (`[[[…]]]`), so the caller has to cap the body, or use
/// [`decode_limited`].
///
/// # Errors
/// [`ERR_EMPTY`] for a body of whitespace only, [`ERR_EOF`] for one that
/// ends inside its value, and Go's scanner text for a syntax error.
pub fn decode(body: &[u8]) -> Result<Node, String> {
    decode_limited(body, usize::MAX)
}

/// [`decode`] for a body of at most `max_values` values: each [`Node`]
/// counts, the outermost, array items and object members alike, at any
/// depth.
///
/// Measured on 64 bits, without what the allocator adds: up to 64 times the
/// size of `body`, as [`decode`], but beside the texts no more than 224 bytes
/// for each of `max_values` (`{"":{"":…}}`).
///
/// # Errors
/// As [`decode`], and [`ERR_VALUES`] for one value more, before anything of
/// it is stored.
pub fn decode_limited(body: &[u8], max_values: usize) -> Result<Node, String> {
    let mut s = Scanner {
        body,
        at: 0,
        depth: 0,
        left: max_values,
    };
    s.skip_space();
    if s.peek().is_none() {
        return Err(ERR_EMPTY.to_owned());
    }
    s.count()?;
    s.value()
}

struct Scanner<'a> {
    body: &'a [u8],
    at: usize,
    /// Arrays and objects open around the current position.
    depth: usize,
    /// Values that may still be read.
    left: usize,
}

impl Scanner<'_> {
    /// Takes one value off the limit, before it is read.
    fn count(&mut self) -> Result<(), String> {
        self.left = self
            .left
            .checked_sub(1)
            .ok_or_else(|| ERR_VALUES.to_owned())?;
        Ok(())
    }

    fn peek(&self) -> Option<u8> {
        self.body.get(self.at).copied()
    }

    fn next(&mut self) -> Result<u8, String> {
        let c = self.peek().ok_or_else(|| ERR_EOF.to_owned())?;
        self.at += 1;
        Ok(c)
    }

    fn skip_space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    /// The next byte after whitespace, not consumed.
    fn peek_token(&mut self) -> Result<u8, String> {
        self.skip_space();
        self.peek().ok_or_else(|| ERR_EOF.to_owned())
    }

    fn value(&mut self) -> Result<Node, String> {
        match self.peek_token()? {
            b'{' => self.nested(Self::object),
            b'[' => self.nested(Self::array),
            b'"' => {
                self.at += 1;
                self.string().map(Node::String)
            }
            b'-' | b'0'..=b'9' => self.number(),
            b't' => self.literal("true", Node::Bool(true)),
            b'f' => self.literal("false", Node::Bool(false)),
            b'n' => self.literal("null", Node::Null),
            c => Err(invalid(c, "looking for beginning of value")),
        }
    }

    /// Reads an array or object one level deeper, refusing past
    /// [`MAX_DEPTH`].
    fn nested(&mut self, read: fn(&mut Self) -> Result<Node, String>) -> Result<Node, String> {
        if self.depth >= MAX_DEPTH {
            return Err(ERR_DEPTH.to_owned());
        }
        self.depth += 1;
        let node = read(self);
        self.depth -= 1;
        node
    }

    fn literal(&mut self, word: &str, node: Node) -> Result<Node, String> {
        for want in word.bytes() {
            let c = self.next()?;
            if c != want {
                return Err(invalid(
                    c,
                    &format!("in literal {word} (expecting {})", quote(want)),
                ));
            }
        }
        Ok(node)
    }

    fn object(&mut self) -> Result<Node, String> {
        self.at += 1;
        let mut members = Vec::new();
        if self.peek_token()? == b'}' {
            self.at += 1;
            return Ok(Node::Object(members));
        }
        loop {
            let c = self.peek_token()?;
            if c != b'"' {
                return Err(invalid(c, "looking for beginning of object key string"));
            }
            self.count()?;
            self.at += 1;
            let key = self.string()?;
            let c = self.peek_token()?;
            if c != b':' {
                return Err(invalid(c, "after object key"));
            }
            self.at += 1;
            let value = self.value()?;
            members.push((key, value));
            match self.peek_token()? {
                b',' => self.at += 1,
                b'}' => {
                    self.at += 1;
                    return Ok(Node::Object(members));
                }
                c => return Err(invalid(c, "after object key:value pair")),
            }
        }
    }

    fn array(&mut self) -> Result<Node, String> {
        self.at += 1;
        let mut items = Vec::new();
        if self.peek_token()? == b']' {
            self.at += 1;
            return Ok(Node::Array(items));
        }
        loop {
            self.count()?;
            items.push(self.value()?);
            match self.peek_token()? {
                b',' => self.at += 1,
                b']' => {
                    self.at += 1;
                    return Ok(Node::Array(items));
                }
                c => return Err(invalid(c, "after array element")),
            }
        }
    }

    fn digits(&mut self) {
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
    }

    /// A number; it ends at the first byte that cannot continue it (that
    /// byte is the caller's: the decoder stops a top-level value there).
    fn number(&mut self) -> Result<Node, String> {
        let start = self.at;
        if self.peek() == Some(b'-') {
            self.at += 1;
            match self.next()? {
                b'0'..=b'9' => self.at -= 1,
                c => return Err(invalid(c, "in numeric literal")),
            }
        }
        // A leading 0 takes no more digits.
        if self.next()? != b'0' {
            self.digits();
        }
        if self.peek() == Some(b'.') {
            self.at += 1;
            match self.next()? {
                b'0'..=b'9' => self.digits(),
                c => return Err(invalid(c, "after decimal point in numeric literal")),
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            match self.next()? {
                b'0'..=b'9' => self.digits(),
                c => return Err(invalid(c, "in exponent of numeric literal")),
            }
        }
        let digits = self.body.get(start..self.at).unwrap_or_default();
        let text = String::from_utf8_lossy(digits).into_owned();
        Ok(Node::Number(text))
    }

    /// A string after its opening quote.
    fn string(&mut self) -> Result<String, String> {
        let mut out: Vec<u16> = Vec::new();
        let mut bytes: Vec<u8> = Vec::new();
        loop {
            let c = self.next()?;
            match c {
                b'"' => break,
                b'\\' => {
                    flush(&mut bytes, &mut out);
                    match self.next()? {
                        b'"' => out.push(u16::from(b'"')),
                        b'\\' => out.push(u16::from(b'\\')),
                        b'/' => out.push(u16::from(b'/')),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'n' => out.push(u16::from(b'\n')),
                        b'r' => out.push(u16::from(b'\r')),
                        b't' => out.push(u16::from(b'\t')),
                        b'u' => {
                            let mut unit = 0u16;
                            for _ in 0..4 {
                                let h = self.next()?;
                                let digit = char::from(h).to_digit(16).ok_or_else(|| {
                                    invalid(h, "in \\u hexadecimal character escape")
                                })?;
                                unit = unit * 16 + u16::try_from(digit).unwrap_or_default();
                            }
                            out.push(unit);
                        }
                        e => return Err(invalid(e, "in string escape code")),
                    }
                }
                c if c < 0x20 => return Err(invalid(c, "in string literal")),
                c => bytes.push(c),
            }
        }
        flush(&mut bytes, &mut out);
        Ok(String::from_utf16_lossy(&out))
    }
}

/// Moves raw string bytes into UTF-16 units, invalid UTF-8 as U+FFFD.
fn flush(bytes: &mut Vec<u8>, out: &mut Vec<u16>) {
    if !bytes.is_empty() {
        out.extend(String::from_utf8_lossy(bytes).encode_utf16());
        bytes.clear();
    }
}

/// Go's text for a body value of `kind` that does not fit the struct field
/// `field` (a dotted path) of `go_type`.
#[must_use]
pub fn unmarshal(kind: &str, field: &str, go_type: &str) -> String {
    older::unmarshal(kind, "", field, go_type)
}

/// Go's text for a body of `kind` that does not fit the whole request,
/// the Go type `go_type` with its package (`structs.SomeRequest`).
#[must_use]
pub fn value_unmarshal(kind: &str, go_type: &str) -> String {
    format!("json: cannot unmarshal {kind} into Go value of type {go_type}")
}

/// Go's text for an element of `kind` at `index` (zero-based) of the
/// array field `field` whose elements are `go_type`: the path has no "Go
/// struct field" (`.Items.1`; ronin's `docs/protocol/http-api.md`).
#[must_use]
pub fn element_unmarshal(kind: &str, field: &str, index: usize, go_type: &str) -> String {
    format!("json: cannot unmarshal {kind} into .{field}.{index} of type {go_type}")
}

/// Reads `node` as Go decodes the `[]string` struct field `field`: `null`
/// is empty, and so is a `null` element (`""`).
///
/// # Errors
/// Go's type error for a value that is no array ([`unmarshal`]) or an
/// element that is no string ([`element_unmarshal`]).
pub fn string_array(node: Node, field: &str) -> Result<Vec<String>, String> {
    strings(
        node,
        |kind| unmarshal(kind, field, "[]string"),
        |kind, i| element_unmarshal(kind, field, i, "string"),
    )
}

/// [`string_array`] with the texts of a value that is no array and of an
/// element that is no string, by kind and index.
fn strings(
    node: Node,
    no_array: impl Fn(&str) -> String,
    no_string: impl Fn(&str, usize) -> String,
) -> Result<Vec<String>, String> {
    match node {
        Node::Null => Ok(Vec::new()),
        Node::Array(items) => items
            .into_iter()
            .enumerate()
            .map(|(i, item)| match item {
                Node::String(s) => Ok(s),
                Node::Null => Ok(String::new()),
                other => Err(no_string(other.kind(), i)),
            })
            .collect(),
        other => Err(no_array(other.kind())),
    }
}

/// Checks a body value Go decodes into the struct field `field` of
/// `go_type` (`string`, `bool`, `int`, `uint`, `uint64`, `int64`, `float64`,
/// `time.Duration`); `null` fits any. A number must fit a numeric type, and Go
/// names it in the error (`number -1`), at full length: the text is for the
/// client, not for a log (SEC-004).
///
/// `time.Duration` is one that is sent as a Go duration or as whole
/// nanoseconds; one that is sent as a string only is a `string`. That another
/// value of it has a type error like the numbers' is not recorded, nor is the
/// text of a `float64` out of range.
///
/// # Errors
/// Go's type error ([`unmarshal`]); for a string that is no duration the text
/// of [`parse_go_signed`](kiyome_gotypes::duration::parse_go_signed).
pub fn check_scalar(node: &Node, field: &str, go_type: &str) -> Result<(), String> {
    older::check_scalar(node, "", field, go_type)
}

/// `s` as Go's `strconv.ParseUint(s, 10, 64)` reads it: decimal digits
/// only, no sign.
///
/// # Errors
/// Go's text: `strconv.ParseUint: parsing "<s>": invalid syntax`, or
/// `value out of range` for digits beyond u64. It holds all of `s`, so it is
/// for the client, not for a log (SEC-004).
pub fn parse_uint(s: &str) -> Result<u64, String> {
    let digits = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let reason = if digits {
        "value out of range"
    } else {
        "invalid syntax"
    };
    match s.parse::<u64>() {
        Ok(n) if digits => Ok(n),
        _ => Err(format!(
            "strconv.ParseUint: parsing {}: {reason}",
            kiyome_gotypes::quote(s)
        )),
    }
}

/// Whether `a` and `b` name the same field for Go's decoder: equal after
/// folding each character to the upper case of its lower case, so ASCII
/// case, the long s (`ſ` as `S`) and the Kelvin sign (`K` as `K`) match
/// (Go's documented case-insensitive field matching). A few names match
/// that Go keeps apart: `ß` as `ss` and the dotless `ı` as `i`.
#[must_use]
pub fn fold_eq(a: &str, b: &str) -> bool {
    let fold = |s: &str| -> String {
        s.chars()
            .flat_map(char::to_lowercase)
            .flat_map(char::to_uppercase)
            .collect()
    };
    fold(a) == fold(b)
}

/// The type errors of the decoder before Go 1.27, as recorded in unsu's
/// `docs/protocol/http-api.md` §9.14 (Go 1.26). [`value_unmarshal`] is the same
/// for both.
///
/// Each function takes the name of the Go struct that has the field, `""` for an
/// anonymous one, and the whole path from the body's outermost value: `NodeService`
/// and `Service.Port` for `NodeService.Service.Port`. The struct is the innermost
/// one, not the one the path starts from. An embedded struct is part of the path
/// only: `.Alias.Node` is a field of an anonymous struct with an embedded one.
///
/// The recorded paths have neither the index of a list's element nor the key of a
/// map's value: a wrong element has the text of its field, with the element's type
/// (`.Alias.ServiceChecks of type structs.ServiceCheck`). Not recorded are a wrong
/// element in a list of strings ([`string_array`](older::string_array) uses that
/// rule), and what is nested deeper: a field of a struct in a list or a map that is
/// itself a field, a list in a list or in a map. There the caller has to know the
/// path.
pub mod older {
    use kiyome_gotypes::duration::parse_go_signed;

    use super::Node;

    /// Go's text for a value of `kind` that does not fit `go_type`, the type
    /// of the field at `path` or of its element.
    #[must_use]
    pub fn unmarshal(kind: &str, struct_name: &str, path: &str, go_type: &str) -> String {
        format!(
            "json: cannot unmarshal {kind} into Go struct field {struct_name}.{path} of type {go_type}"
        )
    }

    /// [`string_array`](super::string_array) with this decoder's texts.
    ///
    /// # Errors
    /// Go's type error ([`unmarshal`]).
    pub fn string_array(node: Node, struct_name: &str, path: &str) -> Result<Vec<String>, String> {
        super::strings(
            node,
            |kind| unmarshal(kind, struct_name, path, "[]string"),
            |kind, _| unmarshal(kind, struct_name, path, "string"),
        )
    }

    /// [`check_scalar`](super::check_scalar) with this decoder's texts.
    ///
    /// # Errors
    /// Go's type error ([`unmarshal`]), or that of the duration.
    pub fn check_scalar(
        node: &Node,
        struct_name: &str,
        path: &str,
        go_type: &str,
    ) -> Result<(), String> {
        if let (Node::String(s), "time.Duration") = (node, go_type) {
            return parse_go_signed(s).map(drop);
        }
        let numeric = matches!(
            go_type,
            "int" | "uint" | "uint64" | "int64" | "float64" | "time.Duration"
        );
        let fits = match (node, go_type) {
            (Node::Null, _) | (Node::String(_), "string") | (Node::Bool(_), "bool") => true,
            (Node::Number(n), "uint" | "uint64") => n.parse::<u64>().is_ok(),
            (Node::Number(n), "int" | "int64" | "time.Duration") => n.parse::<i64>().is_ok(),
            (Node::Number(n), "float64") => n.parse::<f64>().is_ok_and(f64::is_finite),
            _ => false,
        };
        if fits {
            return Ok(());
        }
        Err(match node {
            Node::Number(n) if numeric => {
                unmarshal(&format!("number {n}"), struct_name, path, go_type)
            }
            other => unmarshal(other.kind(), struct_name, path, go_type),
        })
    }
}
