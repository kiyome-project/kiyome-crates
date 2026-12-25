//! Wire schema checks (`docs/protocol/schema/`).
//!
//! Loads the base schema extracted from MPL Nomad v1.6.5 plus the overlay of
//! later changes, and checks every captured object against it: the msgpack
//! corpus in `fixtures/wire/rpc` (RPC bodies and snapshot records, split by
//! `kiyome_testkit::wire`) and the
//! JSON API recordings in `fixtures/api/recorded`. `samples.toml` names the
//! schema type of each sample. RPC messages labelled `"{method} error"` (the
//! body after a response header with a non-empty `Error`) are skipped: neither
//! checked nor reported as unmapped, so `samples.toml` needs no entry for them.
//!
//! Findings, aggregated per type and field:
//! - `unknown-key`: a key the schema does not have (a field added later);
//! - `missing-field`: a field that is not omitempty but absent;
//! - `zero-omitempty`: an omitempty field present with a zero value;
//! - `kind`: a value whose kind does not fit the field's Go type.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use kiyome_codec::Value;

/// A field as the schema files describe it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Field {
    /// Go field name (absent for embedded fields).
    pub name: Option<String>,
    /// Key on the wire.
    pub wire: Option<String>,
    /// Go type expression.
    #[serde(rename = "type")]
    pub ty: String,
    /// Left out when zero.
    #[serde(default)]
    pub omitempty: bool,
    /// Anonymous field whose fields are inlined.
    #[serde(default)]
    pub embedded: bool,
    /// Never on the wire.
    #[serde(default)]
    pub skip: bool,
    /// Present in one format only: `"json"` for fields the HTTP API adds,
    /// `"msgpack"` for fields the HTTP API leaves out.
    pub only: Option<String>,
    /// With `omitempty`: the one format (`"json"` or `"msgpack"`) that
    /// leaves the field out when zero; the other always sends it.
    pub omitempty_in: Option<String>,
    /// `"duration"`, for a `time.Duration` only: a Go duration string
    /// (`"1m30s"`) in JSON, the integer in msgpack.
    pub json: Option<String>,
    /// Why the overlay has this entry.
    pub evidence: Option<String>,
}

impl Field {
    /// Whether `format` leaves the field out when zero.
    #[must_use]
    pub fn omitempty_for(&self, format: Format) -> bool {
        self.omitempty
            && !matches!(
                (self.omitempty_in.as_deref(), format),
                (Some("json"), Format::Msgpack) | (Some("msgpack"), Format::Json)
            )
    }
}

/// A change to a base field.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    /// New omitempty flag.
    pub omitempty: Option<bool>,
    /// New format scope of omitempty (see [`Field::omitempty_in`]).
    pub omitempty_in: Option<String>,
    /// New form in JSON (see [`Field::json`]).
    pub json: Option<String>,
    /// New Go type.
    #[serde(rename = "type")]
    pub ty: Option<String>,
    /// Why.
    pub evidence: String,
}

/// A type in a schema file: a full definition, or (in the overlay) a patch.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeDef {
    /// Source file of the definition.
    pub file: Option<String>,
    /// Underlying type of a named non-struct type.
    pub underlying: Option<String>,
    /// Struct fields.
    pub fields: Option<Vec<Field>>,
    /// Overlay: fields added to a base type.
    #[serde(default)]
    pub add: Vec<Field>,
    /// Overlay: changes to base fields, by wire name.
    #[serde(default)]
    pub change: BTreeMap<String, Change>,
    /// Overlay: why a new type exists.
    pub evidence: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SchemaFile {
    #[serde(default)]
    types: BTreeMap<String, TypeDef>,
}

/// The merged schema.
#[derive(Debug, Default)]
pub struct Schema {
    /// Types by name.
    pub types: BTreeMap<String, TypeDef>,
}

impl Schema {
    /// Loads the schema files named by `[schema]` in xtask.toml.
    ///
    /// # Errors
    /// As [`Schema::load`].
    pub fn from_config(root: &Path, config: &crate::config::Schema) -> Result<Self> {
        let overlay = config.overlay.as_ref().map(|o| root.join(o));
        Self::load(&root.join(&config.base), overlay.as_deref())
    }

    /// Loads the base schema and applies the overlay.
    ///
    /// # Errors
    /// Fails on unreadable files, overlay entries that patch unknown types or
    /// fields, an `omitempty_in` that names no format, and a `json` that is
    /// not `"duration"` on a `time.Duration`.
    pub fn load(base: &Path, overlay: Option<&Path>) -> Result<Self> {
        let read = |p: &Path| -> Result<SchemaFile> {
            let text =
                std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?;
            toml::from_str(&text).with_context(|| format!("parsing {}", p.display()))
        };
        let mut schema = Schema {
            types: read(base)?.types,
        };
        for (name, patch) in overlay
            .map(read)
            .transpose()?
            .into_iter()
            .flat_map(|o| o.types)
        {
            if patch.fields.is_some() || patch.underlying.is_some() {
                schema.types.insert(name, patch);
                continue;
            }
            let Some(base) = schema.types.get_mut(&name) else {
                bail!("overlay patches unknown type {name}");
            };
            let fields = base.fields.get_or_insert_with(Vec::new);
            for (wire, change) in &patch.change {
                let Some(f) = fields
                    .iter_mut()
                    .find(|f| f.wire.as_deref() == Some(wire.as_str()))
                else {
                    bail!("overlay changes unknown field {name}.{wire}");
                };
                if let Some(o) = change.omitempty {
                    f.omitempty = o;
                }
                if let Some(o) = &change.omitempty_in {
                    f.omitempty_in = Some(o.clone());
                }
                if let Some(j) = &change.json {
                    f.json = Some(j.clone());
                }
                if let Some(t) = &change.ty {
                    f.ty.clone_from(t);
                }
                f.evidence = Some(change.evidence.clone());
            }
            fields.extend(patch.add.iter().cloned());
        }
        for (name, def) in &schema.types {
            for f in def.fields.iter().flatten() {
                if let Some(o) = f.omitempty_in.as_deref()
                    && o != "json"
                    && o != "msgpack"
                {
                    bail!("{name}: omitempty_in must be \"json\" or \"msgpack\", not {o:?}");
                }
                let wire = f.wire.as_deref().unwrap_or_default();
                match f.json.as_deref() {
                    None => {}
                    Some("duration") if f.ty == "time.Duration" => {}
                    Some("duration") => bail!(
                        "{name}.{wire}: json = \"duration\" needs type time.Duration, not {}",
                        f.ty
                    ),
                    Some(other) => bail!("{name}.{wire}: json must be \"duration\", not {other:?}"),
                }
            }
        }
        Ok(schema)
    }

    /// The wire fields of a struct type, with embedded structs inlined.
    #[must_use]
    pub fn wire_fields(&self, ty: &str) -> Option<Vec<&Field>> {
        let def = self.types.get(ty)?;
        let fields = def.fields.as_ref()?;
        let mut out = Vec::new();
        for f in fields.iter().filter(|f| !f.skip) {
            if f.embedded && f.wire.as_deref().is_none_or(str::is_empty) {
                let inner = f.ty.trim_start_matches('*');
                if let Some(sub) = self.wire_fields(inner) {
                    out.extend(sub);
                }
                continue;
            }
            out.push(f);
        }
        Some(out)
    }
}

/// Which wire format a sample came from: it changes how some Go types look.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// msgpack, as decoded by kiyome-codec.
    Msgpack,
    /// JSON from the API recordings (normalised).
    Json,
}

/// A value in a format-independent view.
#[derive(Debug, Clone, PartialEq)]
pub enum Node {
    /// nil / null
    Nil,
    /// boolean
    Bool(bool),
    /// any integer
    Int(i128),
    /// any float
    Float,
    /// string or raw bytes (`len` in bytes)
    Str(String, usize),
    /// a recording placeholder such as `<index:3>` (never zero)
    Placeholder,
    /// array
    Array(Vec<Node>),
    /// map with string keys
    Map(Vec<(String, Node)>),
}

impl Node {
    /// From a decoded msgpack value.
    #[must_use]
    pub fn from_msgpack(v: &Value) -> Self {
        match v {
            Value::Nil => Node::Nil,
            Value::Bool(b) => Node::Bool(*b),
            Value::Uint(u) => Node::Int(i128::from(*u)),
            Value::Int(i) => Node::Int(i128::from(*i)),
            Value::F32(_) | Value::F64(_) => Node::Float,
            Value::Raw(b) => Node::Str(String::from_utf8_lossy(b).into_owned(), b.len()),
            Value::Array(items) => Node::Array(items.iter().map(Node::from_msgpack).collect()),
            Value::Map(entries) => Node::Map(
                entries
                    .iter()
                    .map(|(k, v)| {
                        (
                            k.as_str().unwrap_or_default().to_owned(),
                            Node::from_msgpack(v),
                        )
                    })
                    .collect(),
            ),
        }
    }

    /// From a recorded JSON value.
    #[must_use]
    pub fn from_json(v: &serde_json::Value) -> Self {
        match v {
            serde_json::Value::Null => Node::Nil,
            serde_json::Value::Bool(b) => Node::Bool(*b),
            serde_json::Value::Number(n) => n
                .as_i64()
                .map(i128::from)
                .or_else(|| n.as_u64().map(i128::from))
                .map_or(Node::Float, Node::Int),
            serde_json::Value::String(s) if is_placeholder(s) => Node::Placeholder,
            serde_json::Value::String(s) => Node::Str(s.clone(), s.len()),
            serde_json::Value::Array(items) => {
                Node::Array(items.iter().map(Node::from_json).collect())
            }
            serde_json::Value::Object(map) => Node::Map(
                map.iter()
                    .map(|(k, v)| (k.clone(), Node::from_json(v)))
                    .collect(),
            ),
        }
    }

    fn is_zero(&self) -> bool {
        match self {
            Node::Nil | Node::Bool(false) | Node::Int(0) => true,
            Node::Str(s, _) => s.is_empty(),
            Node::Array(a) => a.is_empty(),
            Node::Map(m) => m.is_empty(),
            _ => false,
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            Node::Nil => "nil",
            Node::Bool(_) => "bool",
            Node::Int(_) => "int",
            Node::Float => "float",
            Node::Str(..) => "string",
            Node::Placeholder => "placeholder",
            Node::Array(_) => "array",
            Node::Map(_) => "map",
        }
    }
}

fn is_placeholder(s: &str) -> bool {
    s == "<time>" || s == "<volatile>" || s.starts_with("<index:")
}

/// A Go `time.Time` in Go's binary form is zero when seconds and nanoseconds are.
fn is_zero_time(node: &Node, format: Format) -> bool {
    match (node, format) {
        (Node::Str(s, 15), Format::Msgpack) => s.bytes().skip(1).take(12).all(|b| b == 0),
        (Node::Str(s, _), Format::Json) => s.starts_with("0001-01-01T00:00:00"),
        _ => false,
    }
}

/// One finding.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Finding {
    /// `unknown-key`, `missing-field`, `zero-omitempty` or `kind`.
    pub category: &'static str,
    /// Type name.
    pub ty: String,
    /// Wire key.
    pub key: String,
    /// Details of the first occurrence.
    pub detail: String,
}

/// Collects findings while walking samples.
#[derive(Debug)]
pub struct Checker<'a> {
    schema: &'a Schema,
    findings: BTreeMap<(&'static str, String, String), (usize, String)>,
    externals: BTreeSet<String>,
}

impl<'a> Checker<'a> {
    /// A checker for `schema`.
    #[must_use]
    pub fn new(schema: &'a Schema) -> Self {
        Checker {
            schema,
            findings: BTreeMap::new(),
            externals: BTreeSet::new(),
        }
    }

    fn report(&mut self, category: &'static str, ty: &str, key: &str, detail: String) {
        // Keep the most informative sample: a non-nil one over nil.
        self.findings
            .entry((category, ty.to_owned(), key.to_owned()))
            .and_modify(|e| {
                e.0 += 1;
                if e.1.ends_with(": nil") && !detail.ends_with(": nil") {
                    e.1.clone_from(&detail);
                }
            })
            .or_insert((1, detail));
    }

    /// Checks `node` against the Go type expression `ty`.
    pub fn check(&mut self, ty: &str, node: &Node, format: Format, at: &str) {
        let schema = self.schema;
        if matches!(node, Node::Placeholder) || ty == "interface{}" {
            return;
        }
        if let Some(inner) = ty.strip_prefix('*') {
            if *node != Node::Nil {
                self.check(inner, node, format, at);
            }
            return;
        }
        if let Some(elem) = ty.strip_prefix("[]") {
            match node {
                Node::Nil => {}
                Node::Array(items) => {
                    for (i, item) in items.iter().enumerate() {
                        self.check(elem, item, format, &format!("{at}[{i}]"));
                    }
                }
                // []byte: raw in msgpack, base64 text in JSON.
                Node::Str(..) if elem == "byte" || elem == "uint8" => {}
                other => self.report(
                    "kind",
                    ty,
                    at,
                    format!("expected {ty}, got {}", other.kind()),
                ),
            }
            return;
        }
        if let Some(rest) = ty.strip_prefix("map[") {
            let value_ty = rest.split_once(']').map_or("interface{}", |(_, v)| v);
            match node {
                Node::Nil => {}
                Node::Map(entries) => {
                    for (k, v) in entries {
                        self.check(value_ty, v, format, &format!("{at}{{{k}}}"));
                    }
                }
                other => self.report(
                    "kind",
                    ty,
                    at,
                    format!("expected {ty}, got {}", other.kind()),
                ),
            }
            return;
        }
        let ok = match ty {
            "string" => matches!(node, Node::Str(..)),
            "bool" => matches!(node, Node::Bool(_)),
            "int" | "int8" | "int16" | "int32" | "int64" | "uint" | "uint8" | "uint16"
            | "uint32" | "uint64" | "byte" | "time.Duration" => matches!(node, Node::Int(_)),
            // net.IP is a byte slice: raw in msgpack, text in JSON.
            "net.IP" => matches!(node, Node::Str(..) | Node::Nil),
            "float32" | "float64" => matches!(node, Node::Float | Node::Int(_)),
            "time.Time" => match format {
                Format::Msgpack => matches!(node, Node::Str(_, 15)),
                // A zero time is null in JSON.
                Format::Json => matches!(node, Node::Str(..) | Node::Nil),
            },
            _ => {
                if let Some(def) = schema.types.get(ty) {
                    if let Some(under) = def.underlying.clone() {
                        self.check(&under, node, format, at);
                    } else {
                        self.check_struct(ty, node, format, at);
                    }
                } else {
                    self.externals.insert(ty.to_owned());
                }
                true
            }
        };
        if !ok {
            self.report(
                "kind",
                ty,
                at,
                format!("expected {ty}, got {}", node.kind()),
            );
        }
    }

    fn check_struct(&mut self, ty: &str, node: &Node, format: Format, at: &str) {
        let schema = self.schema;
        let Node::Map(entries) = node else {
            self.report(
                "kind",
                ty,
                at,
                format!("expected struct {ty}, got {}", node.kind()),
            );
            return;
        };
        let Some(fields) = schema.wire_fields(ty) else {
            return;
        };
        let present: BTreeMap<&str, &Node> = entries.iter().map(|(k, v)| (k.as_str(), v)).collect();
        let in_format = |f: &&&Field| {
            !matches!(
                (f.only.as_deref(), format),
                (Some("json"), Format::Msgpack) | (Some("msgpack"), Format::Json)
            )
        };
        for f in fields.iter().filter(in_format) {
            let wire = f.wire.as_deref().unwrap_or_default();
            let omitempty = f.omitempty_for(format);
            match present.get(wire) {
                None if !omitempty => self.report("missing-field", ty, wire, at.to_owned()),
                None => {}
                Some(v) => {
                    let text = f.json.is_some() && format == Format::Json;
                    let zero = v.is_zero()
                        || (f.ty == "time.Time" && is_zero_time(v, format))
                        || (text && matches!(v, Node::Str(s, _) if s == "0s"));
                    if omitempty && zero {
                        self.report("zero-omitempty", ty, wire, at.to_owned());
                    }
                    let ty = if text { "string" } else { &f.ty };
                    self.check(ty, v, format, &format!("{at}.{wire}"));
                }
            }
        }
        let known: BTreeSet<&str> = fields
            .iter()
            .filter(in_format)
            .filter_map(|f| f.wire.as_deref())
            .collect();
        for (k, v) in entries {
            if !known.contains(k.as_str()) {
                let sample = match v {
                    Node::Str(s, _) => {
                        format!("string {:?}", s.chars().take(30).collect::<String>())
                    }
                    Node::Int(i) => format!("int {i}"),
                    other => other.kind().to_owned(),
                };
                self.report("unknown-key", ty, k, format!("{at}: {sample}"));
            }
        }
    }

    /// Findings sorted by category, type and key.
    #[must_use]
    pub fn findings(&self) -> Vec<(Finding, usize)> {
        self.findings
            .iter()
            .map(|((category, ty, key), (count, detail))| {
                (
                    Finding {
                        category,
                        ty: ty.clone(),
                        key: key.clone(),
                        detail: detail.clone(),
                    },
                    *count,
                )
            })
            .collect()
    }

    /// Go types the schema does not define (from other packages).
    #[must_use]
    pub fn externals(&self) -> &BTreeSet<String> {
        &self.externals
    }
}

/// Which schema type each sample has.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Samples {
    /// RPC bodies by `"<Method> request"` / `"<Method> response"`.
    #[serde(default)]
    pub rpc: BTreeMap<String, String>,
    /// Snapshot records by record type number.
    #[serde(default)]
    pub snapshot: BTreeMap<String, String>,
    /// API recordings by `"<scenario>/<step>"`; `[]T` for arrays.
    #[serde(default)]
    pub json: BTreeMap<String, String>,
    /// Response bodies in CLI recordings by `"<METHOD> <path>"`; a `*` path
    /// segment matches any one segment (exact keys win, then fewest `*`).
    #[serde(default)]
    pub cli: BTreeMap<String, String>,
}

/// Runs all checks; returns the report lines and whether it is clean.
///
/// # Errors
/// Fails on unreadable inputs.
pub fn run(root: &Path, config: &crate::config::Schema) -> Result<(Vec<String>, bool)> {
    let schema = Schema::from_config(root, config)?;
    let samples_path = root.join(&config.base).with_file_name("samples.toml");
    let samples: Samples = toml::from_str(&std::fs::read_to_string(samples_path)?)?;
    samples.validate()?;
    let mut checker = Checker::new(&schema);
    let mut unmapped = BTreeSet::new();
    let mut bad = Vec::new();

    for m in kiyome_testkit::wire::corpus_in(&root.join(&config.wire_corpus))
        .map_err(|e| anyhow::anyhow!(e))?
    {
        // Error replies carry an empty map, not a reply struct.
        if m.label.ends_with(" error") {
            continue;
        }
        let ty = match m.label.strip_prefix("snapshot ") {
            Some(kind) => samples.snapshot.get(kind),
            None => samples.rpc.get(&m.label),
        };
        match ty {
            Some(ty) if ty == "-" => {}
            Some(ty) => {
                let value: Value = kiyome_codec::from_slice(&m.bytes)?;
                checker.check(ty, &Node::from_msgpack(&value), Format::Msgpack, &m.label);
            }
            None => {
                unmapped.insert(m.label);
            }
        }
    }
    for path in sorted_dirs(&root.join("fixtures/api/recorded"))? {
        let recording: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
        let text = |v: &serde_json::Value, p: &str| {
            v.pointer(p)
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        let scenario = text(&recording, "/scenario");
        let steps = recording
            .pointer("/steps")
            .and_then(serde_json::Value::as_array);
        for step in steps.into_iter().flatten() {
            let key = format!("{scenario}/{}", text(step, "/name"));
            let body = step
                .pointer("/response/body")
                .unwrap_or(&serde_json::Value::Null);
            let status = step
                .pointer("/response/status")
                .and_then(serde_json::Value::as_u64);
            if status != Some(200) || body.is_string() {
                continue;
            }
            match samples.json.get(&key) {
                Some(ty) if ty == "-" => {}
                Some(ty) => checker.check(ty, &Node::from_json(body), Format::Json, &key),
                None => {
                    unmapped.insert(key);
                }
            }
        }
    }
    // A tree without CLI recordings has none to check.
    for path in sorted_dirs(&root.join("fixtures/cli/recorded")).unwrap_or_default() {
        let recording: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
        let file = path.file_name().unwrap_or_default().to_string_lossy();
        check_cli(
            &file,
            &recording,
            &samples,
            &mut checker,
            &mut unmapped,
            &mut bad,
        );
    }
    let mut lines: Vec<String> = checker
        .findings()
        .into_iter()
        .map(|(f, n)| format!("{} {}.{} ×{n}: {}", f.category, f.ty, f.key, f.detail))
        .collect();
    lines.append(&mut bad);
    let clean = lines.is_empty() && unmapped.is_empty();
    lines.extend(unmapped.iter().map(|u| format!("unmapped sample {u}")));
    if !checker.externals().is_empty() {
        lines.push(format!(
            "external types (not checked): {:?}",
            checker.externals()
        ));
    }
    Ok((lines, clean))
}

/// Whether `[cli]` pattern segment `p` can match segment `s` (`*` needs a
/// non-empty segment).
fn segment_matches(p: &str, s: &str) -> bool {
    p == s || (p == "*" && !s.is_empty())
}

impl Samples {
    /// Rejects `[cli]` keys that could tie: two patterns of equal specificity
    /// (same segment count and number of `*`) that match a common path.
    ///
    /// # Errors
    /// Names the first ambiguous pair.
    pub fn validate(&self) -> Result<()> {
        let keys: Vec<(&String, Vec<&str>)> = self
            .cli
            .keys()
            .map(|k| (k, k.split('/').collect()))
            .collect();
        let stars = |p: &[&str]| p.iter().filter(|s| **s == "*").count();
        for (i, (k, p)) in keys.iter().enumerate() {
            for (l, q) in keys.iter().skip(i + 1) {
                if p.len() == q.len()
                    && stars(p) == stars(q)
                    && p.iter()
                        .zip(q)
                        .all(|(x, y)| x == y || *x == "*" || *y == "*")
                {
                    anyhow::bail!("ambiguous [cli] patterns: {k} and {l}");
                }
            }
        }
        Ok(())
    }
}

/// The `[cli]` type for `key` (`"<METHOD> <path>"`): the exact key, else the
/// matching pattern (a `*` segment matches one segment) with the fewest `*`.
/// Ties are impossible after `Samples::validate`.
fn cli_type<'a>(samples: &'a Samples, key: &str) -> Option<&'a String> {
    if let Some(ty) = samples.cli.get(key) {
        return Some(ty);
    }
    let segments: Vec<&str> = key.split('/').collect();
    samples
        .cli
        .iter()
        .filter_map(|(pattern, ty)| {
            let parts: Vec<&str> = pattern.split('/').collect();
            (parts.len() == segments.len()
                && parts
                    .iter()
                    .zip(&segments)
                    .all(|(p, s)| segment_matches(p, s)))
            .then(|| (parts.iter().filter(|p| **p == "*").count(), ty))
        })
        .min_by_key(|m| m.0)
        .map(|m| m.1)
}

/// Checks the JSON response bodies of a CLI recording, mapped by
/// `"<METHOD> <path>"` in `[cli]`; an empty 200 body is skipped, a non-empty one that is not
/// JSON goes to `bad`.
///
fn check_cli(
    file: &str,
    recording: &serde_json::Value,
    samples: &Samples,
    checker: &mut Checker<'_>,
    unmapped: &mut BTreeSet<String>,
    bad: &mut Vec<String>,
) {
    let text = |v: &serde_json::Value, p: &str| {
        v.pointer(p)
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let scenario = text(recording, "/name");
    let steps = recording
        .pointer("/steps")
        .and_then(serde_json::Value::as_array);
    for step in steps.into_iter().flatten() {
        let exchanges = step
            .pointer("/exchanges")
            .and_then(serde_json::Value::as_array);
        for exchange in exchanges.into_iter().flatten() {
            let status = exchange
                .pointer("/status")
                .and_then(serde_json::Value::as_u64);
            if status != Some(200) {
                continue;
            }
            let key = format!("{} {}", text(exchange, "/method"), text(exchange, "/path"));
            let raw = text(exchange, "/body");
            // An empty 200 body (e.g. a successful DELETE) has nothing to type-check.
            if raw.trim().is_empty() {
                continue;
            }
            let body = match serde_json::from_str::<serde_json::Value>(&raw) {
                Ok(body) => body,
                Err(e) => {
                    bad.push(format!(
                        "unparsable cli body {file} step {} {key}: {e}",
                        text(step, "/name")
                    ));
                    continue;
                }
            };
            match cli_type(samples, &key) {
                Some(ty) if ty == "-" => {}
                Some(ty) => checker.check(
                    ty,
                    &Node::from_json(&body),
                    Format::Json,
                    &format!("{scenario}/{} {key}", text(step, "/name")),
                ),
                None => {
                    unmapped.insert(format!("cli {key}"));
                }
            }
        }
    }
}

fn sorted_dirs(dir: &Path) -> Result<Vec<std::path::PathBuf>> {
    let mut paths: Vec<_> = std::fs::read_dir(dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    paths.sort();
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    const BASE: &str = r#"
[types.Outer]
[[types.Outer.fields]]
name = "Name"
wire = "Name"
type = "string"
[[types.Outer.fields]]
name = "Count"
wire = "Count"
type = "uint64"
omitempty = true
[[types.Outer.fields]]
embedded = true
type = "*Meta"
[[types.Outer.fields]]
name = "Hidden"
wire = "Hidden"
type = "string"
skip = true
[[types.Outer.fields]]
name = "Items"
wire = "Items"
type = "[]*Inner"
[[types.Outer.fields]]
name = "ByKey"
wire = "ByKey"
type = "map[string]Inner"
[[types.Outer.fields]]
name = "When"
wire = "When"
type = "time.Time"
omitempty = true

[types.Meta]
[[types.Meta.fields]]
name = "Index"
wire = "Index"
type = "uint64"

[types.Inner]
[[types.Inner.fields]]
name = "Ok"
wire = "Ok"
type = "bool"

[types.Names]
underlying = "[]string"
"#;

    const OVERLAY: &str = r#"
[types.Outer.change]
Name = { omitempty = true, evidence = "absent" }
[types.Outer]
add = [{ name = "Extra", wire = "Extra", type = "float64", only = "json", evidence = "x" }]
[types.New]
evidence = "new"
fields = [{ name = "Ratio", wire = "Ratio", type = "float64" }]
"#;

    fn schema(dir: &tempfile::TempDir, overlay: &str) -> Result<Schema> {
        std::fs::write(dir.path().join("base.toml"), BASE)?;
        std::fs::write(dir.path().join("overlay.toml"), overlay)?;
        Schema::load(
            &dir.path().join("base.toml"),
            Some(&dir.path().join("overlay.toml")),
        )
    }

    fn json(text: &str) -> Node {
        Node::from_json(&serde_json::from_str(text).unwrap())
    }

    fn findings(schema: &Schema, ty: &str, node: &Node, format: Format) -> Vec<String> {
        let mut c = Checker::new(schema);
        c.check(ty, node, format, "s");
        c.findings()
            .into_iter()
            .map(|(f, n)| format!("{} {}.{} x{n}", f.category, f.ty, f.key))
            .collect()
    }

    #[test]
    fn overlay_patches_adds_and_defines() {
        let dir = tempfile::tempdir().unwrap();
        let s = schema(&dir, OVERLAY).unwrap();
        let wires: Vec<&str> = s
            .wire_fields("Outer")
            .unwrap()
            .iter()
            .filter_map(|f| f.wire.as_deref())
            .collect();
        // Embedded Meta inlined, skipped Hidden dropped, Extra added.
        assert_eq!(
            wires,
            ["Name", "Count", "Index", "Items", "ByKey", "When", "Extra"]
        );
        assert!(s.wire_fields("Outer").unwrap()[0].omitempty);
        assert!(s.types.contains_key("New"));
        assert!(s.wire_fields("Names").is_none());
        assert!(s.wire_fields("Nope").is_none());

        assert!(
            schema(&dir, "[types.Ghost]\nadd = []")
                .unwrap_err()
                .to_string()
                .contains("unknown type Ghost")
        );
        let bad = "[types.Outer.change]\nGhost = { omitempty = true, evidence = \"x\" }";
        assert!(
            schema(&dir, bad)
                .unwrap_err()
                .to_string()
                .contains("unknown field Outer.Ghost")
        );
        let ty = "[types.Outer.change]\nCount = { type = \"int64\", evidence = \"signed\" }";
        assert_eq!(
            schema(&dir, ty).unwrap().wire_fields("Outer").unwrap()[1].ty,
            "int64"
        );
        std::fs::write(dir.path().join("broken.toml"), "[[[").unwrap();
        assert!(Schema::load(&dir.path().join("broken.toml"), None).is_err());
    }

    #[test]
    fn checker_reports_each_category() {
        let dir = tempfile::tempdir().unwrap();
        let s = schema(&dir, OVERLAY).unwrap();
        // Clean JSON object (Extra is JSON-only, placeholders count as set).
        let ok = json(
            r#"{"Name":"a","Index":"<index:1>","Items":[{"Ok":true},null],"ByKey":{"k":{"Ok":false}},"Extra":1.5}"#,
        );
        assert_eq!(
            findings(&s, "Outer", &ok, Format::Json),
            Vec::<String>::new()
        );
        // Missing non-omitempty, zero omitempty, unknown key, wrong kinds.
        let bad = json(
            r#"{"Count":0,"Index":"x","Items":{},"ByKey":[],"Zzz":1,"When":"0001-01-01T00:00:00Z"}"#,
        );
        assert_eq!(
            findings(&s, "Outer", &bad, Format::Json),
            [
                "kind []*Inner.s.Items x1",
                "kind map[string]Inner.s.ByKey x1",
                "kind uint64.s.Index x1",
                "missing-field Outer.Extra x1",
                "unknown-key Outer.Zzz x1",
                "zero-omitempty Outer.Count x1",
                "zero-omitempty Outer.When x1",
            ]
        );
        // msgpack: Extra is JSON-only and so unknown there; time is 15 raw bytes.
        let mut zero_time = vec![1u8];
        zero_time.extend([0; 12]);
        zero_time.extend([0xff, 0xff]);
        let mp = Value::Map(vec![
            (Value::str("Name"), Value::str("a")),
            (Value::str("Index"), Value::Uint(3)),
            (Value::str("Items"), Value::Nil),
            (Value::str("ByKey"), Value::Nil),
            (Value::str("When"), Value::Raw(zero_time)),
            (Value::str("Extra"), Value::F64(1.0)),
        ]);
        assert_eq!(
            findings(&s, "Outer", &Node::from_msgpack(&mp), Format::Msgpack),
            ["unknown-key Outer.Extra x1", "zero-omitempty Outer.When x1"]
        );
        // Scalars, pointers, aliases, externals and non-maps.
        assert_eq!(
            findings(&s, "Names", &json(r#"["a"]"#), Format::Json),
            Vec::<String>::new()
        );
        assert_eq!(
            findings(&s, "*New", &json(r#"{"Ratio":2}"#), Format::Json),
            Vec::<String>::new()
        );
        assert_eq!(
            findings(&s, "Inner", &json("3"), Format::Json),
            ["kind Inner.s x1"]
        );
        assert_eq!(
            findings(&s, "[]byte", &json(r#""YWJj""#), Format::Json),
            Vec::<String>::new()
        );
        assert_eq!(
            findings(&s, "net.IP", &json(r#""10.0.0.1""#), Format::Json),
            Vec::<String>::new()
        );
        assert_eq!(
            findings(&s, "interface{}", &json("[1]"), Format::Json),
            Vec::<String>::new()
        );
        assert_eq!(
            findings(
                &s,
                "time.Time",
                &json(r#""2026-01-01T00:00:00Z""#),
                Format::Json
            ),
            Vec::<String>::new()
        );
        assert_eq!(
            findings(&s, "string", &json("1"), Format::Json),
            ["kind string.s x1"]
        );
        let mut c = Checker::new(&s);
        c.check("pkg.Other", &json("1"), Format::Json, "s");
        assert!(c.externals().contains("pkg.Other"));
    }

    #[test]
    fn findings_keep_a_non_nil_sample() {
        let dir = tempfile::tempdir().unwrap();
        let s = schema(&dir, OVERLAY).unwrap();
        let mut c = Checker::new(&s);
        c.check(
            "Inner",
            &json(r#"{"Ok":true,"New":null}"#),
            Format::Json,
            "a",
        );
        c.check(
            "Inner",
            &json(r#"{"Ok":true,"New":"x"}"#),
            Format::Json,
            "b",
        );
        c.check("Inner", &json(r#"{"Ok":true,"New":7}"#), Format::Json, "c");
        let f = c.findings();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].1, 3);
        assert_eq!(f[0].0.detail, r#"b: string "x""#);
    }

    // req: WIRE-007
    #[test]
    fn a_json_duration_checks_by_format() {
        let dir = tempfile::tempdir().unwrap();
        let s = schema(
            &dir,
            r#"
[types.T]
fields = [
  { name = "Wait", wire = "Wait", type = "time.Duration", omitempty = true, json = "duration" },
  { name = "TTL", wire = "TTL", type = "time.Duration" },
]
[types.Inner.change]
Ok = { type = "time.Duration", json = "duration", evidence = "y" }
"#,
        )
        .unwrap();
        let none = Vec::<String>::new();
        let of_json = |ty: &str, text: &str| findings(&s, ty, &json(text), Format::Json);
        assert_eq!(of_json("T", r#"{"Wait":"10s","TTL":5}"#), none);
        assert_eq!(of_json("T", r#"{"TTL":5}"#), none);
        assert_eq!(
            of_json("T", r#"{"Wait":5,"TTL":5}"#),
            ["kind string.s.Wait x1"]
        );
        assert_eq!(
            of_json("T", r#"{"Wait":"1s","TTL":"5s"}"#),
            ["kind time.Duration.s.TTL x1"]
        );
        assert_eq!(
            of_json("T", r#"{"Wait":"0s","TTL":0}"#),
            ["zero-omitempty T.Wait x1"]
        );
        // A change of the overlay sets it too.
        assert_eq!(of_json("Inner", r#"{"Ok":"0s"}"#), none);

        let of_msgpack = |wait: Value| {
            let map = Value::Map(vec![
                (Value::str("Wait"), wait),
                (Value::str("TTL"), Value::Uint(5)),
            ]);
            findings(&s, "T", &Node::from_msgpack(&map), Format::Msgpack)
        };
        assert_eq!(of_msgpack(Value::Uint(5)), none);
        assert_eq!(
            of_msgpack(Value::str("5s")),
            ["kind time.Duration.s.Wait x1"]
        );
    }

    // req: WIRE-007
    #[test]
    fn json_duration_is_refused_on_other_types() {
        let dir = tempfile::tempdir().unwrap();
        for ty in ["int64", "string", "*time.Duration", "[]time.Duration"] {
            let overlay = format!(
                r#"[types.T]
fields = [{{ name = "Wait", wire = "Wait", type = "{ty}", json = "duration" }}]"#
            );
            let e = schema(&dir, &overlay).unwrap_err().to_string();
            assert_eq!(
                e,
                format!("T.Wait: json = \"duration\" needs type time.Duration, not {ty}")
            );
        }
        for (change, want) in [
            (
                r#"json = "duration""#,
                "Inner.Ok: json = \"duration\" needs type time.Duration, not bool",
            ),
            (
                r#"type = "time.Duration", json = "text""#,
                "Inner.Ok: json must be \"duration\", not \"text\"",
            ),
        ] {
            let overlay = format!("[types.Inner.change]\nOk = {{ {change}, evidence = \"y\" }}");
            assert_eq!(schema(&dir, &overlay).unwrap_err().to_string(), want);
        }
    }

    #[test]
    fn omitempty_in_one_format() {
        let dir = tempfile::tempdir().unwrap();
        let s = schema(
            &dir,
            r#"
[types.Inner]
add = [
  { name = "Lock", wire = "Lock", type = "interface{}", omitempty = true, omitempty_in = "json", evidence = "x" },
  { name = "Seq", wire = "Seq", type = "uint64", omitempty = true, omitempty_in = "msgpack", evidence = "z" },
]
[types.Inner.change]
Ok = { omitempty = true, omitempty_in = "json", evidence = "y" }
"#,
        )
        .unwrap();
        // A change scopes a base field's omitempty the same way; a field
        // scoped to msgpack is the mirror image.
        assert_eq!(
            findings(&s, "Inner", &json(r#"{"Seq":0}"#), Format::Json),
            Vec::<String>::new()
        );
        assert_eq!(
            findings(&s, "Inner", &json("{}"), Format::Json),
            ["missing-field Inner.Seq x1"]
        );
        assert_eq!(
            findings(
                &s,
                "Inner",
                &Node::from_msgpack(&Value::Map(vec![(Value::str("Lock"), Value::Nil)])),
                Format::Msgpack
            ),
            ["missing-field Inner.Ok x1"]
        );
        // JSON leaves it out; msgpack sends it, nil included.
        assert_eq!(
            findings(&s, "Inner", &json(r#"{"Ok":true,"Seq":1}"#), Format::Json),
            Vec::<String>::new()
        );
        assert_eq!(
            findings(
                &s,
                "Inner",
                &json(r#"{"Ok":true,"Seq":1,"Lock":null}"#),
                Format::Json
            ),
            ["zero-omitempty Inner.Lock x1"]
        );
        let with = |lock: Option<Value>| {
            let mut entries = vec![(Value::str("Ok"), Value::Bool(true))];
            entries.extend(lock.map(|v| (Value::str("Lock"), v)));
            Node::from_msgpack(&Value::Map(entries))
        };
        assert_eq!(
            findings(&s, "Inner", &with(Some(Value::Nil)), Format::Msgpack),
            Vec::<String>::new()
        );
        assert_eq!(
            findings(&s, "Inner", &with(None), Format::Msgpack),
            ["missing-field Inner.Lock x1"]
        );
        // Only "json" and "msgpack" name a format.
        let bad = schema(
            &dir,
            r#"
[types.Inner]
add = [{ name = "Lock", wire = "Lock", type = "bool", omitempty = true, omitempty_in = "xml", evidence = "x" }]
"#,
        );
        assert!(bad.unwrap_err().to_string().contains("omitempty_in"));
    }

    /// A copy of `xtask/tests/data/schema-tree` (shared with the CLI tests).
    fn test_tree() -> tempfile::TempDir {
        fn copy(from: &Path, to: &Path) {
            std::fs::create_dir_all(to).unwrap();
            for entry in std::fs::read_dir(from).unwrap() {
                let entry = entry.unwrap();
                let target = to.join(entry.file_name());
                if entry.file_type().unwrap().is_dir() {
                    copy(&entry.path(), &target);
                } else {
                    std::fs::copy(entry.path(), target).unwrap();
                }
            }
        }
        let dir = tempfile::tempdir().unwrap();
        copy(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/schema-tree"),
            dir.path(),
        );
        dir
    }

    /// Expected on the shared test tree; the CLI tests check the same lines.
    pub(crate) const TREE_FINDINGS: &[&str] = &[
        "kind Inner.s/bad.Ptrs{p} ×1: expected struct Inner, got int",
        "kind net.IP.s/bad.IP ×1: expected net.IP, got int",
        "kind string.snapshot 1.Name ×1: expected string, got int",
        "missing-field Outer.MpOnly ×1: snapshot 1",
        "missing-field Outer.JsonOnly ×2: s/bad",
        "unknown-key Outer.Zzz ×2: s/bad2: string \"set\"",
        "zero-omitempty Outer.When ×2: Thing.Get request",
        "unmapped sample s/other",
        "unmapped sample snapshot 9",
        "external types (not checked): {\"pkg.Thing\"}",
    ];

    #[test]
    fn run_on_the_test_tree() {
        let dir = test_tree();
        let (lines, clean) = run(dir.path(), &crate::config::tree_schema()).unwrap();
        assert!(!clean);
        for expected in TREE_FINDINGS {
            assert!(
                lines.iter().any(|l| l == expected),
                "missing {expected:?} in {lines:#?}"
            );
        }
        assert_eq!(lines.len(), 45);
    }

    #[test]
    fn cli_recordings_are_checked_by_method_and_path() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("base.toml"), BASE).unwrap();
        let schema = Schema::load(&dir.path().join("base.toml"), None).unwrap();
        let samples: Samples = toml::from_str(
            "[cli]\n\"GET /v1/things\" = \"[]Outer\"\n\"GET /v1/agent/self\" = \"-\"\n",
        )
        .unwrap();
        let recording = serde_json::json!({"name": "c", "steps": [{"name": "one", "exchanges": [
            {"method": "GET", "path": "/v1/things", "status": 200, "body": "[{\"Zzz\":1}]"},
            {"method": "GET", "path": "/v1/agent/self", "status": 200, "body": "{\"a\":1}"},
            {"method": "GET", "path": "/v1/nope", "status": 200, "body": "{}"},
            {"method": "GET", "path": "/v1/gone", "status": 404, "body": "{}"},
            {"method": "GET", "path": "/v1/text", "status": 404, "body": "not json"},
        ]}]});
        let mut checker = Checker::new(&schema);
        let mut unmapped = BTreeSet::new();
        let mut bad = Vec::new();
        check_cli(
            "r.json",
            &recording,
            &samples,
            &mut checker,
            &mut unmapped,
            &mut bad,
        );
        assert_eq!(bad.len(), 0);
        assert_eq!(unmapped, BTreeSet::from(["cli GET /v1/nope".to_owned()]));
        let found: Vec<String> = checker
            .findings()
            .into_iter()
            .map(|(f, _)| format!("{} {}.{}: {}", f.category, f.ty, f.key, f.detail))
            .collect();
        assert!(
            found
                .iter()
                .any(|f| f.starts_with("unknown-key Outer.Zzz: c/one GET /v1/things")),
            "{found:#?}"
        );
    }

    /// Runs `check_cli` for one 200 exchange per path against `[cli]` text;
    /// returns unmapped keys, unparsable lines and the checker's findings.
    fn cli_run(cli: &str, paths: &[&str], body: &str) -> (BTreeSet<String>, Vec<String>, usize) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("base.toml"), BASE).unwrap();
        let schema = Schema::load(&dir.path().join("base.toml"), None).unwrap();
        let samples: Samples = toml::from_str(cli).unwrap();
        samples.validate().unwrap();
        let exchanges: Vec<_> = paths
            .iter()
            .map(|p| serde_json::json!({"method": "GET", "path": p, "status": 200, "body": body}))
            .collect();
        let recording =
            serde_json::json!({"name": "c", "steps": [{"name": "one", "exchanges": exchanges}]});
        let mut checker = Checker::new(&schema);
        let (mut unmapped, mut bad) = (BTreeSet::new(), Vec::new());
        check_cli(
            "r.json",
            &recording,
            &samples,
            &mut checker,
            &mut unmapped,
            &mut bad,
        );
        (unmapped, bad, checker.findings().len())
    }

    #[test]
    fn cli_patterns_match_one_segment() {
        // req: WIRE-007
        let (unmapped, _, _) = cli_run(
            "[cli]\n\"GET /v1/job/*\" = \"-\"\n",
            &["/v1/job/web", "/v1/job/web/allocations", "/v1/job/"],
            "{}",
        );
        assert_eq!(
            unmapped,
            BTreeSet::from([
                "cli GET /v1/job/".to_owned(),
                "cli GET /v1/job/web/allocations".to_owned()
            ])
        );
    }

    #[test]
    fn exact_cli_keys_beat_patterns() {
        // req: WIRE-007
        // Body {"Zzz":1} is an unknown-key finding against Outer, fine for "-":
        // only the intended winner may be "-", so any wrong pick is observable.
        let (unmapped, bad, found) = cli_run(
            "[cli]\n\"GET /v1/a/*\" = \"Outer\"\n\"GET /v1/a/b\" = \"-\"\n",
            &["/v1/a/b"],
            "{\"Zzz\":1}",
        );
        assert_eq!((unmapped.len(), bad.len(), found), (0, 0, 0));
        // Fewest `*` wins among patterns.
        let (unmapped, bad, found) = cli_run(
            "[cli]\n\"GET /v1/*/*\" = \"Outer\"\n\"GET /v1/c/*\" = \"-\"\n",
            &["/v1/c/d"],
            "{\"Zzz\":1}",
        );
        assert_eq!((unmapped.len(), bad.len(), found), (0, 0, 0));
        // Sanity: the losing type does produce a finding.
        let (_, _, found) = cli_run(
            "[cli]\n\"GET /v1/*/*\" = \"Outer\"\n",
            &["/v1/c/d"],
            "{\"Zzz\":1}",
        );
        assert!(found > 0);
    }

    #[test]
    fn ambiguous_cli_patterns_are_an_error() {
        // req: WIRE-007
        // Detected at load, though no recording hits /v1/a/b.
        let samples: Samples =
            toml::from_str("[cli]\n\"GET /v1/*/b\" = \"-\"\n\"GET /v1/a/*\" = \"-\"\n").unwrap();
        let msg = samples.validate().unwrap_err().to_string();
        assert!(msg.contains("GET /v1/*/b"), "{msg}");
        assert!(msg.contains("GET /v1/a/*"), "{msg}");
        // Disjoint, or of different specificity, is fine.
        let ok: Samples = toml::from_str(
            "[cli]\n\"GET /v1/*/b\" = \"-\"\n\"GET /v1/a/c\" = \"-\"\n\"GET /v1/*/*\" = \"-\"\n\"POST /v1/*/b\" = \"-\"\n\"GET /v1/*\" = \"-\"\n",
        )
        .unwrap();
        ok.validate().unwrap();
    }

    #[test]
    fn empty_cli_body_is_skipped() {
        // req: WIRE-007
        for body in ["", "  \n"] {
            let (_, bad, _) = cli_run("[cli]\n", &["/v1/operator/raft/peer"], body);
            assert!(bad.is_empty(), "{body:?}: {bad:?}");
        }
    }

    #[test]
    fn unparsable_cli_body_is_a_finding() {
        // req: WIRE-007
        let (_, bad, _) = cli_run("[cli]\n", &["/v1/text"], "not json");
        assert_eq!(bad.len(), 1);
        assert!(bad[0].starts_with("unparsable cli body r.json step one GET /v1/text"));
    }

    #[test]
    fn edge_cases_of_loading_and_walking() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("base.toml"), BASE).unwrap();
        let s = Schema::load(&dir.path().join("base.toml"), None).unwrap();
        assert!(s.types.contains_key("Outer"));
        // An embedded type the schema does not define contributes no fields.
        let mut s = s;
        s.types.insert(
            "Ext".into(),
            TypeDef {
                fields: Some(vec![Field {
                    name: None,
                    wire: None,
                    ty: "pkg.Other".into(),
                    omitempty: false,
                    embedded: true,
                    skip: false,
                    only: None,
                    omitempty_in: None,
                    json: None,
                    evidence: None,
                }]),
                ..TypeDef::default()
            },
        );
        assert!(s.wire_fields("Ext").unwrap().is_empty());
        // A type with neither fields nor an underlying type is not checked.
        s.types.insert("Bare".into(), TypeDef::default());
        assert_eq!(
            findings(&s, "Bare", &json("{}"), Format::Json),
            Vec::<String>::new()
        );
        let kinds: Vec<&str> = [
            Node::Nil,
            Node::Bool(true),
            Node::Int(1),
            Node::Float,
            Node::Str(String::new(), 0),
            Node::Placeholder,
            Node::Array(vec![]),
            Node::Map(vec![]),
        ]
        .iter()
        .map(Node::kind)
        .collect();
        assert_eq!(
            kinds,
            [
                "nil",
                "bool",
                "int",
                "float",
                "string",
                "placeholder",
                "array",
                "map"
            ]
        );
    }

    #[test]
    fn node_views_of_both_formats() {
        assert_eq!(Node::from_json(&serde_json::json!(1.5)), Node::Float);
        assert_eq!(
            Node::from_json(&serde_json::json!(u64::MAX)),
            Node::Int(i128::from(u64::MAX))
        );
        assert_eq!(
            Node::from_json(&serde_json::json!("<time>")),
            Node::Placeholder
        );
        assert_eq!(Node::from_msgpack(&Value::F32(1.0)), Node::Float);
        assert_eq!(Node::from_msgpack(&Value::Int(-1)), Node::Int(-1));
        assert_eq!(Node::from_msgpack(&Value::Bool(true)), Node::Bool(true));
        assert_eq!(
            Node::from_msgpack(&Value::Array(vec![Value::Nil])),
            Node::Array(vec![Node::Nil])
        );
        assert!(!is_zero_time(&Node::Int(0), Format::Json));
    }
}
