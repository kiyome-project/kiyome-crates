//! Generates the Rust module named by `[schema] output` from the wire schema
//! (`docs/protocol/schema/`). The domain types are thereby derived from the
//! protocol documents only (docs/spec/02-clean-room.md).
//!
//! Go → Rust:
//! - `string`, `bool`, sized integers and floats map directly; `int`/`uint`
//!   are 64-bit; `time.Duration` is `i64` nanoseconds, which a field with
//!   `json = "duration"` writes as text (`1m30s`) in JSON;
//! - `time.Time` → `GoTime`, `[]byte` → `Bytes`, `net.IP` → `Option<IpBytes>`,
//!   `interface{}` and undocumented external types → `Opaque`;
//! - `*T` → `Option<T>` (`Option<Box<T>>` for structs): nil is `None`;
//! - `[]T` → `Option<Vec<T>>` and `map[K]V` → `Option<IndexMap<K, V>>`, so
//!   nil and empty stay distinct and Go map order survives a round trip;
//!   elements of `[]*T` are non-nil, values of `map[K]*T` may be nil;
//! - named non-struct types become type aliases.
//!
//! Structs get a generated `Serialize` that leaves out zero `omitempty`
//! fields and format-specific fields (`only`), a derived `Deserialize` with
//! defaults for absent fields, and a `GoZero` impl.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};

use crate::schema::{Field, Schema};

/// Appends a line; writing to a `String` cannot fail.
macro_rules! w {
    ($out:expr, $($arg:tt)*) => {
        let _ = writeln!($out, $($arg)*);
    };
}

const KEYWORDS: &[&str] = &[
    "as", "async", "await", "box", "break", "const", "continue", "dyn", "else", "enum", "extern",
    "false", "fn", "for", "gen", "if", "impl", "in", "let", "loop", "macro", "match", "mod",
    "move", "mut", "priv", "pub", "ref", "return", "static", "struct", "trait", "true", "try",
    "type", "typeof", "unsafe", "unsized", "use", "virtual", "where", "while", "yield",
];

/// `JobModifyIndex` → `job_modify_index`, `CPU` → `cpu`, `AddressIPv6` → `address_ipv6`.
#[must_use]
pub fn snake(name: &str) -> String {
    let name = name.replace("IPv6", "Ipv6").replace("IPv4", "Ipv4");
    let chars: Vec<char> = name.chars().collect();
    let mut out = String::new();
    for (i, &c) in chars.iter().enumerate() {
        let prev = i.checked_sub(1).and_then(|p| chars.get(p)).copied();
        let next = chars.get(i + 1).copied();
        if c.is_uppercase() && i > 0 {
            let after_lower = prev.is_some_and(|p| p.is_lowercase() || p.is_ascii_digit());
            let acronym_end =
                prev.is_some_and(char::is_uppercase) && next.is_some_and(char::is_lowercase);
            if after_lower || acronym_end {
                out.push('_');
            }
        }
        out.extend(c.to_lowercase());
    }
    if KEYWORDS.contains(&out.as_str()) {
        format!("r#{out}")
    } else {
        out
    }
}

/// Maps Go types to Rust types for one schema.
pub struct Mapper<'a> {
    schema: &'a Schema,
}

impl<'a> Mapper<'a> {
    /// A mapper for `schema`.
    #[must_use]
    pub fn new(schema: &'a Schema) -> Self {
        Mapper { schema }
    }

    fn is_struct(&self, name: &str) -> bool {
        self.schema
            .types
            .get(name)
            .is_some_and(|t| t.fields.is_some())
    }

    /// The Rust type of a Go type expression.
    ///
    /// # Errors
    /// Fails on Go types the generator cannot express (channels, functions).
    pub fn rust(&self, go: &str) -> Result<String> {
        if let Some(inner) = go.strip_prefix('*') {
            let mapped = self.element(inner)?;
            return Ok(if self.is_struct(inner) {
                format!("Option<Box<{mapped}>>")
            } else {
                format!("Option<{mapped}>")
            });
        }
        if go.starts_with("[]") || go.starts_with("map[") {
            return Ok(format!("Option<{}>", self.collection(go)?));
        }
        // net.IP is a byte slice: it can be nil.
        if go == "net.IP" {
            return Ok("Option<IpBytes>".into());
        }
        self.scalar(go)
    }

    /// A slice element: pointers are non-nil values.
    fn element(&self, go: &str) -> Result<String> {
        let go = go.trim_start_matches('*');
        if go.starts_with("[]") || go.starts_with("map[") {
            return self.collection(go);
        }
        self.scalar(go)
    }

    fn collection(&self, go: &str) -> Result<String> {
        if go == "[]byte" || go == "[]uint8" {
            return Ok("Bytes".into());
        }
        if let Some(elem) = go.strip_prefix("[]") {
            return Ok(format!("Vec<{}>", self.element(elem)?));
        }
        let rest = go.strip_prefix("map[").context("not a collection")?;
        let (key, value) = rest.split_once(']').context("malformed map type")?;
        // Map values that are pointers can be nil (observed: allocated task lifecycles).
        let value = match value.strip_prefix('*') {
            Some(inner) => format!("Option<{}>", self.element(inner)?),
            None => self.element(value)?,
        };
        Ok(format!("IndexMap<{}, {value}>", self.scalar(key)?))
    }

    fn scalar(&self, go: &str) -> Result<String> {
        Ok(match go {
            "string" => "String".into(),
            "bool" => "bool".into(),
            "int" | "int64" | "time.Duration" => "i64".into(),
            "int8" => "i8".into(),
            "int16" => "i16".into(),
            "int32" | "rune" => "i32".into(),
            "uint" | "uint64" | "uintptr" => "u64".into(),
            "uint8" | "byte" => "u8".into(),
            "uint16" => "u16".into(),
            "uint32" => "u32".into(),
            "float32" => "f32".into(),
            "float64" => "f64".into(),
            "time.Time" => "GoTime".into(),
            "net.IP" => "IpBytes".into(),
            "interface{}" | "any" => "Opaque".into(),
            other if other.starts_with("chan") || other.starts_with("func") => {
                bail!("cannot map Go type {other}")
            }
            other if self.schema.types.contains_key(other) => rust_ident(other),
            // Undocumented external types are kept losslessly.
            _ => "Opaque".into(),
        })
    }
}

/// The Rust identifier of a schema type name: a Go `pkg.Name` becomes
/// `PkgName`; unqualified names are unchanged.
fn rust_ident(go: &str) -> String {
    match go.split_once('.') {
        Some((pkg, name)) => {
            let mut chars = pkg.chars();
            let head: String = chars
                .next()
                .into_iter()
                .flat_map(char::to_uppercase)
                .collect();
            format!("{head}{}{name}", chars.as_str())
        }
        None => go.to_owned(),
    }
}

fn doc(text: &str) -> String {
    text.replace('\n', " ")
}

fn emit_struct(
    out: &mut String,
    mapper: &Mapper<'_>,
    go_name: &str,
    file: Option<&str>,
    fields: &[&Field],
) -> Result<()> {
    let name = &rust_ident(go_name);
    let mut fields: Vec<&Field> = fields
        .iter()
        .copied()
        .filter(|f| f.wire.as_deref().is_some_and(|w| !w.is_empty()))
        .collect();
    fields.sort_by(|a, b| {
        a.wire
            .as_deref()
            .unwrap_or_default()
            .as_bytes()
            .cmp(b.wire.as_deref().unwrap_or_default().as_bytes())
    });
    let mut seen = BTreeSet::new();
    let mut rows = Vec::new();
    for f in &fields {
        let wire = f.wire.as_deref().unwrap_or_default();
        let ident = snake(f.name.as_deref().unwrap_or(wire));
        if !seen.insert(ident.clone()) {
            bail!("{go_name}: two fields map to `{ident}`");
        }
        rows.push((wire, ident, mapper.rust(&f.ty)?, *f));
    }

    let source = file.map_or(String::new(), |f| format!(" (`{f}`)"));
    w!(out, "/// Go `{go_name}`{source}.");
    w!(
        out,
        "#[derive(Debug, Clone, Default, PartialEq, Deserialize)]"
    );
    w!(out, "#[serde(default)]");
    w!(out, "pub struct {name} {{");
    for (wire, ident, ty, f) in &rows {
        let mut notes = vec![format!("Wire key `{wire}`, Go type `{}`", f.ty)];
        if f.omitempty {
            notes.push(match &f.omitempty_in {
                Some(format) => format!("omitted when zero in {format}"),
                None => "omitted when zero".into(),
            });
        }
        if let Some(only) = &f.only {
            notes.push(format!("{only} only"));
        }
        if f.json.is_some() {
            notes.push("a duration string in JSON".into());
        }
        w!(out, "    /// {}.", doc(&notes.join("; ")));
        w!(out, "    #[serde(rename = {wire:?})]");
        w!(out, "    pub {ident}: {ty},");
    }
    w!(out, "}}\n");

    let conditions: Vec<Option<String>> = rows
        .iter()
        .map(|(_, ident, _, f)| write_condition(ident, f))
        .collect();
    let needs_format = conditions.iter().flatten().any(|c| c.contains("json"))
        || rows.iter().any(|(.., f)| f.json.is_some());
    w!(out, "impl Serialize for {name} {{");
    w!(
        out,
        "    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {{"
    );
    if needs_format {
        w!(out, "        let json = s.is_human_readable();");
    }
    let st = if rows.is_empty() { "st" } else { "mut st" };
    w!(
        out,
        "        let {st} = s.serialize_struct({name:?}, {})?;",
        rows.len()
    );
    for ((wire, ident, _, f), condition) in rows.iter().zip(conditions) {
        let write = write_field(wire, ident, f);
        match condition {
            None => {
                w!(out, "        {write}");
            }
            Some(cond) => {
                w!(out, "        if {cond} {{ {write} }}");
            }
        }
    }
    w!(out, "        st.end()\n    }}\n}}\n");

    w!(out, "impl GoZero for {name} {{");
    if rows.is_empty() {
        w!(out, "    fn is_go_zero(&self) -> bool {{ true }}");
    } else {
        let all: Vec<String> = rows
            .iter()
            .map(|(_, ident, ..)| format!("self.{ident}.is_go_zero()"))
            .collect();
        w!(
            out,
            "    fn is_go_zero(&self) -> bool {{ {} }}",
            all.join(" && ")
        );
    }
    w!(out, "}}\n");
    Ok(())
}

/// The statement that writes the field.
fn write_field(wire: &str, ident: &str, f: &Field) -> String {
    let write = format!("st.serialize_field({wire:?}, &self.{ident})?;");
    if f.json.is_none() {
        return write;
    }
    let text = format!("kiyome_gotypes::duration::format_go_signed(self.{ident})");
    format!("if json {{ st.serialize_field({wire:?}, &{text})?; }} else {{ {write} }}")
}

/// When `Serialize` writes the field: its format (`only`) and, for
/// omitempty, a non-zero value in the formats that leave it out.
fn write_condition(ident: &str, f: &Field) -> Option<String> {
    let mut conds = Vec::new();
    match f.only.as_deref() {
        Some("json") => conds.push("json".to_owned()),
        Some("msgpack") => conds.push("!json".to_owned()),
        _ => {}
    }
    if f.omitempty {
        let nonzero = format!("!self.{ident}.is_go_zero()");
        conds.push(match f.omitempty_in.as_deref() {
            Some("json") => format!("(!json || {nonzero})"),
            Some("msgpack") => format!("(json || {nonzero})"),
            _ => nonzero,
        });
    }
    let joined = conds.join(" && ");
    match conds.len() {
        0 => None,
        // A lone scoped condition needs no parentheses.
        1 if joined.starts_with('(') => Some(joined[1..joined.len() - 1].to_owned()),
        _ => Some(joined),
    }
}

/// Encoder the generated `go` helper uses to re-encode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    /// `kiyome_codec::to_vec`: Nomad's (ronin's) rules.
    Plain,
    /// `Options::consul()`: Consul's rules.
    Consul,
}

impl Codec {
    /// The `[schema] codec` value: absent for plain, or `"consul"`.
    ///
    /// # Errors
    /// Fails on any other value, naming the key and the value.
    pub fn from_config(value: Option<&str>) -> Result<Self> {
        match value {
            None => Ok(Self::Plain),
            Some("consul") => Ok(Self::Consul),
            Some(other) => bail!("[schema] codec must be \"consul\" or absent, not {other:?}"),
        }
    }

    /// The expression that encodes `value` in the generated `go` helper.
    const fn encode(self) -> &'static str {
        match self {
            Self::Plain => "kiyome_codec::to_vec(&value)\n",
            Self::Consul => "kiyome_codec::to_vec_with(&value, kiyome_codec::Options::consul())\n",
        }
    }
}

/// Renders the generated module (unformatted).
///
/// # Errors
/// Fails on unmappable types or field name clashes.
pub fn render(schema: &Schema, title: &str, codec: Codec) -> Result<String> {
    let mapper = Mapper::new(schema);
    let mut out = String::new();
    let _ = write!(
        out,
        "// @generated by `cargo xtask structs-gen` from the wire schema. Do not edit.\n\
         //! {title}, generated from the wire schema.\n\n\
         use indexmap::IndexMap;\n\
         use serde::ser::SerializeStruct as _;\n\
         use serde::{{Deserialize, Serialize, Serializer}};\n\n\
         use kiyome_gotypes::{{Bytes, GoTime, GoZero, IpBytes, Opaque}};\n\n",
    );
    for (name, def) in &schema.types {
        if let Some(under) = &def.underlying {
            let source = def
                .file
                .as_deref()
                .map_or(String::new(), |f| format!(" (`{f}`)"));
            w!(out, "/// Go `{name}`{source}: `{under}`.");
            w!(
                out,
                "pub type {} = {};\n",
                rust_ident(name),
                mapper.rust(under)?
            );
            continue;
        }
        let fields = schema.wire_fields(name).unwrap_or_default();
        emit_struct(&mut out, &mapper, name, def.file.as_deref(), &fields)?;
    }
    out.push_str(
        "/// Decodes msgpack as the named struct type and encodes it again; `None`\n\
         /// for an unknown name. For tooling and the corpus tests.\n\
         ///\n\
         /// # Errors\n\
         /// Fails when the bytes do not decode as that type.\n\
         #[must_use]\n\
         pub fn reencode_msgpack(type_name: &str, bytes: &[u8]) -> Option<Result<Vec<u8>, kiyome_codec::Error>> {\n\
         fn go<T: serde::de::DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<Vec<u8>, kiyome_codec::Error> {\n\
         let value: T = kiyome_codec::from_slice(bytes)?;\n",
    );
    out.push_str(codec.encode());
    out.push_str("}\nSome(match type_name {\n");
    for (name, def) in &schema.types {
        if def.fields.is_some() {
            w!(out, "{name:?} => go::<{}>(bytes),", rust_ident(name));
        }
    }
    out.push_str("_ => return None,\n})\n}\n");
    Ok(out)
}

/// Formats Rust source with rustfmt.
///
/// # Errors
/// Fails if rustfmt is missing or rejects the source.
pub fn rustfmt(source: &str) -> Result<String> {
    // Always the pinned toolchain's rustfmt (rust-toolchain.toml), also when
    // running under `cargo +nightly` (coverage), whose toolchain lacks it.
    let mut child = Command::new("rustfmt")
        .env_remove("RUSTUP_TOOLCHAIN")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["--edition", "2024", "--emit", "stdout"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("running rustfmt")?;
    child
        .stdin
        .take()
        .context("rustfmt stdin")?
        .write_all(source.as_bytes())?;
    let output = child.wait_with_output()?;
    if !output.status.success() {
        bail!("rustfmt: {}", String::from_utf8_lossy(&output.stderr));
    }
    Ok(String::from_utf8(output.stdout)?)
}

/// Writes (or with `check`, compares) the generated module.
///
/// # Errors
/// Fails on schema errors, rustfmt errors, or (with `check`) a stale file.
pub fn run(root: &Path, config: &crate::config::Schema, check: bool) -> Result<String> {
    let codec = Codec::from_config(config.codec.as_deref())?;
    let schema = Schema::from_config(root, config)?;
    let source = rustfmt(&render(&schema, &config.title, codec)?)?;
    let output = config.output.display();
    let path = root.join(&config.output);
    if check {
        let current = std::fs::read_to_string(&path).unwrap_or_default();
        if current != source {
            bail!("structs-gen: {output} is stale; run `cargo xtask structs-gen`");
        }
        return Ok(format!(
            "structs-gen: up to date ({} types)",
            schema.types.len()
        ));
    }
    std::fs::create_dir_all(path.parent().unwrap_or(root))?;
    std::fs::write(&path, &source).with_context(|| format!("writing {}", path.display()))?;
    Ok(format!(
        "structs-gen: wrote {output} ({} types)",
        schema.types.len()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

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

    #[test]
    fn run_on_the_test_tree() {
        let dir = test_tree();
        let config = crate::config::tree_schema();
        assert!(
            run(dir.path(), &config, true)
                .unwrap_err()
                .to_string()
                .contains("is stale")
        );
        assert_eq!(
            run(dir.path(), &config, false).unwrap(),
            format!("structs-gen: wrote {} (7 types)", config.output.display())
        );
        assert_eq!(
            run(dir.path(), &config, true).unwrap(),
            "structs-gen: up to date (7 types)"
        );
        let code = std::fs::read_to_string(dir.path().join(&config.output)).unwrap();
        for expected in TREE_CODE {
            assert!(code.contains(expected), "missing {expected:?}");
        }
        // A type name that is not a Rust identifier fails in rustfmt.
        let base = dir.path().join("docs/protocol/schema/nomad-1.6.5.toml");
        let mut text = std::fs::read_to_string(&base).unwrap();
        text.push_str("\n[types.\"Bad-Name\"]\nfields = []\n");
        std::fs::write(&base, text).unwrap();
        assert!(
            run(dir.path(), &config, false)
                .unwrap_err()
                .to_string()
                .starts_with("rustfmt:")
        );
    }

    /// Expected in the code generated from the shared test tree.
    const TREE_CODE: &[&str] = &[
        "pub r#type: String,",
        "pub http_check: String,",
        "pub address_ipv6: String,",
        "pub nodes2: i8,",
        "pub items: Option<Vec<Inner>>,",
        "pub ptrs: Option<IndexMap<String, Option<Inner>>>,",
        "pub sub: Option<Box<Inner>>,",
        "pub ip: Option<IpBytes>,",
        "pub raw: Option<Bytes>,",
        "pub ext: Opaque,",
        "pub count: i64,",
        "pub type Labels = Option<IndexMap<String, String>>;",
        "pub type Names = Option<Vec<String>>;",
        "if json {",
        "if !json {",
    ];

    // req: WIRE-007
    #[test]
    fn qualified_type_names_become_rust_idents() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("s.toml"),
            "[types.\"api.KVOp\"]\nunderlying = \"string\"\n\
             [types.\"types.CheckID\"]\nunderlying = \"string\"\n\
             [types.Op]\n\
             [[types.Op.fields]]\nname = \"Verb\"\nwire = \"Verb\"\ntype = \"api.KVOp\"\n\
             [[types.Op.fields]]\nname = \"Checks\"\nwire = \"Checks\"\ntype = \"[]types.CheckID\"\n",
        )
        .unwrap();
        let schema = Schema::load(&dir.path().join("s.toml"), None).unwrap();
        let code =
            rustfmt(&render(&schema, "T", Codec::from_config(None).unwrap()).unwrap()).unwrap();
        for expected in [
            "/// Go `api.KVOp`",
            "pub type ApiKVOp = String;",
            "pub type TypesCheckID = String;",
            "pub verb: ApiKVOp,",
            "pub checks: Option<Vec<TypesCheckID>>,",
        ] {
            assert!(code.contains(expected), "missing {expected:?} in {code}");
        }
        assert!(!code.contains("pub type api."));
    }

    #[test]
    fn rustfmt_rejects_invalid_source() {
        assert!(
            rustfmt("fn (")
                .unwrap_err()
                .to_string()
                .starts_with("rustfmt:")
        );
    }

    #[test]
    fn omitempty_in_one_format_serializes_per_format() {
        let field = |wire: &str, omitempty_in: Option<&str>| Field {
            name: Some(wire.into()),
            wire: Some(wire.into()),
            ty: "interface{}".into(),
            omitempty: true,
            embedded: false,
            skip: false,
            only: None,
            omitempty_in: omitempty_in.map(Into::into),
            json: None,
            evidence: None,
        };
        let (lock, items) = (field("Lock", Some("json")), field("Items", Some("msgpack")));
        let schema = Schema::default();
        let mut out = String::new();
        emit_struct(&mut out, &Mapper::new(&schema), "V", None, &[&lock, &items]).unwrap();
        assert!(out.contains("let json = s.is_human_readable();"), "{out}");
        assert!(
            out.contains(
                r#"if !json || !self.lock.is_go_zero() { st.serialize_field("Lock", &self.lock)?; }"#
            ),
            "{out}"
        );
        assert!(
            out.contains(
                r#"if json || !self.items.is_go_zero() { st.serialize_field("Items", &self.items)?; }"#
            ),
            "{out}"
        );
        assert!(out.contains("omitted when zero in json"), "{out}");
        // Plain omitempty does not ask for the format.
        let mut plain = String::new();
        let count = Field {
            omitempty_in: None,
            ..field("Count", None)
        };
        emit_struct(&mut plain, &Mapper::new(&schema), "P", None, &[&count]).unwrap();
        assert!(!plain.contains("is_human_readable"), "{plain}");
        // Combined with `only`, the scoped condition keeps its precedence.
        let both = Field {
            only: Some("json".into()),
            ..field("Both", Some("json"))
        };
        assert_eq!(
            write_condition("both", &both).unwrap(),
            "json && (!json || !self.both.is_go_zero())"
        );
        assert_eq!(
            write_condition(
                "x",
                &Field {
                    omitempty: false,
                    ..field("X", None)
                }
            ),
            None
        );
    }

    // req: WIRE-007
    #[test]
    fn a_json_duration_is_text_in_json_only() {
        let field = |wire: &str, json: Option<&str>| Field {
            name: Some(wire.into()),
            wire: Some(wire.into()),
            ty: "time.Duration".into(),
            omitempty: false,
            embedded: false,
            skip: false,
            only: None,
            omitempty_in: None,
            json: json.map(Into::into),
            evidence: None,
        };
        let code = |fields: &[&Field]| {
            let mut out = String::new();
            emit_struct(
                &mut out,
                &Mapper::new(&Schema::default()),
                "V",
                None,
                fields,
            )
            .unwrap();
            out
        };
        let (wait, ttl) = (field("Wait", Some("duration")), field("TTL", None));
        let out = code(&[&wait, &ttl]);
        for expected in [
            "Wire key `Wait`, Go type `time.Duration`; a duration string in JSON.",
            "    pub wait: i64,",
            "        let json = s.is_human_readable();",
            "        if json { st.serialize_field(\"Wait\", &kiyome_gotypes::duration::format_go_signed(self.wait))?; } \
             else { st.serialize_field(\"Wait\", &self.wait)?; }",
            "        st.serialize_field(\"TTL\", &self.ttl)?;",
        ] {
            assert!(out.contains(expected), "missing {expected:?} in {out}");
        }
        // With omitempty it is left out as before.
        let optional = Field {
            omitempty: true,
            ..field("Wait", Some("duration"))
        };
        let out = code(&[&optional]);
        assert!(
            out.contains("if !self.wait.is_go_zero() { if json {"),
            "{out}"
        );
        rustfmt(&out).unwrap();
        // Without the option nothing asks for the format.
        assert!(!code(&[&ttl]).contains("json"));
    }

    #[test]
    fn nested_and_scalar_types_map() {
        let schema = Schema::default();
        let m = Mapper::new(&schema);
        assert_eq!(m.rust("[][]string").unwrap(), "Option<Vec<Vec<String>>>");
        assert_eq!(
            m.rust("map[string]string").unwrap(),
            "Option<IndexMap<String, String>>"
        );
        assert_eq!(
            m.rust("map[string][]int").unwrap(),
            "Option<IndexMap<String, Vec<i64>>>"
        );
        assert_eq!(
            m.rust("[]map[string]bool").unwrap(),
            "Option<Vec<IndexMap<String, bool>>>"
        );
        for (go, rust) in [
            ("int8", "i8"),
            ("int16", "i16"),
            ("int32", "i32"),
            ("uint8", "u8"),
            ("uint16", "u16"),
            ("uint32", "u32"),
            ("uint64", "u64"),
            ("float32", "f32"),
            ("float64", "f64"),
            ("time.Duration", "i64"),
            ("any", "Opaque"),
        ] {
            assert_eq!(m.rust(go).unwrap(), rust, "{go}");
        }
        assert!(m.rust("map[string").is_err());
        assert!(m.rust("func()").is_err());
    }

    // req: WIRE-007
    #[test]
    fn codec_defaults_to_plain_encoding() {
        let codec = Codec::from_config(None).unwrap();
        let code = render(&Schema::default(), "T", codec).unwrap();
        assert!(code.contains("kiyome_codec::to_vec(&value)"), "{code}");
        assert!(!code.contains("to_vec_with"), "{code}");
    }

    // req: WIRE-007
    #[test]
    fn consul_codec_encodes_with_consul_options() {
        let codec = Codec::from_config(Some("consul")).unwrap();
        let code = render(&Schema::default(), "T", codec).unwrap();
        assert!(
            code.contains("kiyome_codec::to_vec_with(&value, kiyome_codec::Options::consul())"),
            "{code}"
        );
    }

    // req: WIRE-007
    #[test]
    fn unknown_codec_is_a_config_error() {
        let err = Codec::from_config(Some("nomad")).unwrap_err().to_string();
        assert_eq!(
            err,
            "[schema] codec must be \"consul\" or absent, not \"nomad\""
        );
    }

    #[test]
    fn snake_case_names() {
        assert_eq!(snake("JobModifyIndex"), "job_modify_index");
        assert_eq!(snake("ID"), "id");
        assert_eq!(snake("CPU"), "cpu");
        assert_eq!(snake("MemoryMB"), "memory_mb");
        assert_eq!(snake("AddressIPv6"), "address_ipv6");
        assert_eq!(snake("HTTPHealthCheck"), "http_health_check");
        assert_eq!(snake("Type"), "r#type");
        assert_eq!(snake("Nodes2"), "nodes2");
    }
}
