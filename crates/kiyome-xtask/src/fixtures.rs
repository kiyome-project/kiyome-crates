//! Black-box API fixture recording (spec 02 §3, CR-2; spec 08 §5 `compat-api`).
//!
//! The protocol team describes request sequences as TOML scenarios. `record`
//! replays a scenario against a running agent (the reference Nomad binary, or
//! ronin) and writes the responses as normalised, deterministic JSON. `diff`
//! compares two recordings structurally; that is how ronin's behaviour is
//! checked against the reference.
//!
//! The tool holds no knowledge of any API: which fields are timestamps or
//! indexes, and which headers matter, is declared per scenario.
//!
//! ```toml
//! name = "status"
//! [normalize]
//! index_keys = ["x-nomad-index"]
//! headers = ["content-type", "x-nomad-index"]
//! addresses = true
//! [[step]]
//! name = "leader"
//! path = "/v1/status/leader"
//! expect_status = 200
//! ```
//!
//! A step can wait for asynchronous state: it repeats the request until a
//! JSON pointer in the response has the expected value, and records only the
//! last response.
//!
//! ```toml
//! [[step]]
//! name = "alloc-running"
//! path = "/v1/job/web/allocations"
//! wait = { pointer = "/0/ClientStatus", equals = "running" }
//! ```
//!
//! With `index_above`, a JSON pointer into the body, the answer's
//! `X-Nomad-Index` must also be above the index found there: the read saw a
//! later write than that object's. With `gap`, two numbers in the body
//! must lie at least `at_least` apart, so that a wait can count an
//! object's writes from its creation:
//!
//! ```toml
//! wait = { pointer = "/0/Status", equals = "ready", gap = { pointer = "/0/ModifyIndex", from = "/0/CreateIndex", at_least = 2 } }
//! ```
//!
//! A step can read a stream of newline-delimited JSON (`/v1/event/stream`):
//! it reads until `frames` lines other than the `{}` heartbeat have come or
//! `timeout_ms` has passed, and records the lines as `{"stream": […]}`.
//!
//! ```toml
//! [[step]]
//! name = "jobs"
//! path = "/v1/event/stream?topic=Job&index=${reg}"
//! stream = { frames = 2, timeout_ms = 3000 }
//! ```

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::Path;
use std::sync::LazyLock;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::Deserialize;
use serde_json::{Map, Value, json};

/// A recorded request sequence.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    /// Name; also the output file name.
    pub name: String,
    /// What the scenario covers.
    #[serde(default)]
    pub description: String,
    /// Normalisation rules.
    #[serde(default)]
    pub normalize: Normalize,
    /// The compose profile `record.sh` records the scenario against;
    /// [`Scenario::profile`] gives the default.
    #[serde(default, rename = "profile")]
    pub compose_profile: Option<String>,
    /// Requests, in order.
    #[serde(rename = "step")]
    pub steps: Vec<Step>,
    /// The directory `body_file` paths are relative to (the repository
    /// root); set by the caller, not read from the file.
    #[serde(skip)]
    pub root: std::path::PathBuf,
    /// The response header carrying the index `index_above` compares
    /// (`[fixtures] index_header`); set by the caller, not read from the file.
    #[serde(skip)]
    pub index_header: String,
}

/// Rules that make recordings deterministic.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Normalize {
    /// Object keys (or lower-case header names) holding timestamps; non-zero values become `"<time>"`.
    #[serde(default)]
    pub time_keys: Vec<String>,
    /// Keys holding monotonically increasing indexes; values become `"<index:N>"` by ascending rank.
    #[serde(default)]
    pub index_keys: Vec<String>,
    /// Response headers to record (lower case). Others are dropped.
    #[serde(default)]
    pub headers: Vec<String>,
    /// Keep UUID-shaped strings instead of replacing them with `<uuid:N>`.
    #[serde(default)]
    pub keep_uuids: bool,
    /// Replace `ip:port` strings with `<addr>`.
    #[serde(default)]
    pub addresses: bool,
    /// Keys whose values vary between runs for reasons outside the API's
    /// contract (measured durations, Go map order in a joined string); their
    /// values become `"<volatile>"`.
    #[serde(default)]
    pub volatile_keys: Vec<String>,
    /// Regexes for parts of strings that vary between runs (a periodic or
    /// dispatched child job's ID carries the launch time); matches become
    /// `<volatile>`.
    #[serde(default, deserialize_with = "regexes")]
    pub volatile_patterns: Vec<Regex>,
}

fn regexes<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Vec<Regex>, D::Error> {
    Vec::<String>::deserialize(d)?
        .iter()
        .map(|p| Regex::new(p).map_err(serde::de::Error::custom))
        .collect()
}

/// One request.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    /// Step name.
    pub name: String,
    /// HTTP method.
    #[serde(default = "default_method")]
    pub method: String,
    /// Path and query; `${var}` is substituted from captures.
    pub path: String,
    /// Request headers; values are substituted.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Request body (JSON text); substituted.
    pub body: Option<String>,
    /// A file, relative to the repository root, sent as the raw body (a
    /// snapshot archive); the recording names the file.
    pub body_file: Option<String>,
    /// Record the body as the shape of a snapshot archive
    /// ([`summarise_archive`]) instead of its bytes.
    #[serde(default)]
    pub archive: bool,
    /// Record the body as the shape of a metrics answer
    /// ([`summarise_metrics`]) with the gauges whose names start with these.
    #[serde(default)]
    pub metrics: Vec<String>,
    /// Fail the recording if the status differs.
    pub expect_status: Option<u16>,
    /// Variables to capture from the JSON response: name → JSON pointer.
    #[serde(default)]
    pub capture: BTreeMap<String, String>,
    /// Repeat the request until the response matches.
    pub wait: Option<Wait>,
    /// Record the body as its exact text (`{"raw": …}`) instead of parsed
    /// JSON, for formatting that parsing would lose.
    #[serde(default)]
    pub raw: bool,
    /// Record the path as written, `${var}` and all, instead of substituted:
    /// for captured values that differ between runs (an index in a token).
    #[serde(default)]
    pub path_template: bool,
    /// Read the answer as a stream of lines (`GET` only, without `wait`).
    pub stream: Option<StreamRead>,
}

/// How long a stream step reads.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamRead {
    /// Stop once this many frames (lines other than the `{}` heartbeat)
    /// have come; `None` reads until the timeout.
    pub frames: Option<usize>,
    /// Stop reading after this many milliseconds; this is no error.
    pub timeout_ms: u64,
}

/// Repeat a request until a JSON pointer in the response equals a value.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wait {
    /// JSON pointer into the response body.
    pub pointer: String,
    /// The value to wait for.
    pub equals: Value,
    /// Requests before giving up.
    #[serde(default = "default_attempts")]
    pub attempts: u32,
    /// Pause between requests, in milliseconds.
    #[serde(default = "default_interval_ms")]
    pub interval_ms: u64,
    /// A JSON pointer into the response body: the answer's `X-Nomad-Index`
    /// must also be above the index there, so that the read saw a write
    /// after that object's (a blocked evaluation's completion).
    pub index_above: Option<String>,
    /// Two numbers in the body that must also lie at least `at_least`
    /// apart: writes counted from an object's creation, whatever its
    /// absolute index (a node's re-registration).
    pub gap: Option<Gap>,
}

/// A [`Wait`]'s distance between two numbers of the body.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gap {
    /// JSON pointer to the larger number (`/0/ModifyIndex`).
    pub pointer: String,
    /// JSON pointer to the number it is counted from (`/0/CreateIndex`).
    pub from: String,
    /// The least difference.
    pub at_least: u64,
}

impl Gap {
    /// Whether `body` has both numbers, at least `at_least` apart.
    fn holds(&self, body: &Value) -> bool {
        let number = |p: &str| body.pointer(p).and_then(index_value);
        number(&self.pointer)
            .zip(number(&self.from))
            .is_some_and(|(to, from)| to.checked_sub(from).is_some_and(|d| d >= self.at_least))
    }
}

fn default_method() -> String {
    "GET".to_owned()
}

const fn default_attempts() -> u32 {
    60
}

const fn default_interval_ms() -> u64 {
    500
}

impl Scenario {
    /// Loads a scenario file.
    ///
    /// # Errors
    /// Fails if the file cannot be read or parsed.
    pub fn load(path: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let scenario: Self =
            toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        let name = &scenario.name;
        // The name becomes `<out>/<name>.json`: no separators, no dot-only names.
        if name.is_empty()
            || name == "."
            || name == ".."
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            bail!(
                "{}: scenario name {name:?} must match [A-Za-z0-9._-]+ and not be . or ..",
                path.display()
            );
        }
        Ok(scenario)
    }

    /// The compose profile to record against: `reference` (the dev agent)
    /// unless the scenario names another.
    #[must_use]
    pub fn profile(&self) -> &str {
        self.compose_profile.as_deref().unwrap_or("reference")
    }
}

static VAR: LazyLock<Regex> = LazyLock::new(|| compile(r"\$\{([A-Za-z0-9_]+)\}"));
/// A UUID, for normalisers a product adds (its own `fixtures` subcommands).
pub static UUID: LazyLock<Regex> = LazyLock::new(|| {
    compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
});
pub(crate) static ADDR: LazyLock<Regex> =
    LazyLock::new(|| compile(r"\b\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}\b"));

/// Compiles a constant pattern.
///
/// # Panics
/// On an invalid pattern; callers pass literals.
#[must_use]
#[allow(clippy::expect_used)] // constant patterns, covered by tests
pub fn compile(pattern: &str) -> Regex {
    Regex::new(pattern).expect("valid regex")
}

/// Replaces `${name}` with captured values.
///
/// # Errors
/// Fails on an unknown variable.
pub fn substitute(text: &str, vars: &BTreeMap<String, String>) -> Result<String> {
    let mut missing = None;
    let out = VAR.replace_all(text, |c: &regex::Captures<'_>| {
        let name = &c[1];
        vars.get(name).cloned().unwrap_or_else(|| {
            missing.get_or_insert_with(|| name.to_owned());
            String::new()
        })
    });
    match missing {
        Some(name) => bail!("unknown variable ${{{name}}}"),
        None => Ok(out.into_owned()),
    }
}

/// Reads a captured value: strings as-is, other JSON values as JSON text.
///
/// # Errors
/// Fails if the pointer does not resolve.
pub fn capture(body: &Value, pointer: &str) -> Result<String> {
    match body.pointer(pointer) {
        Some(Value::String(s)) => Ok(s.clone()),
        Some(other) => Ok(other.to_string()),
        None => bail!("capture {pointer} not found in response"),
    }
}

/// An HTTP exchange as seen by the recorder.
#[derive(Debug, Clone, PartialEq)]
pub struct Exchange {
    /// Status code.
    pub status: u16,
    /// Response headers (lower-case names).
    pub headers: BTreeMap<String, String>,
    /// Response body, decoded per its `Content-Encoding`.
    pub body: Vec<u8>,
}

/// Sends requests; abstracted so recording logic is testable without a network.
pub trait Transport {
    /// Performs one request.
    ///
    /// # Errors
    /// Fails on transport errors (not on HTTP error statuses).
    fn send(
        &self,
        method: &str,
        url: &str,
        headers: &BTreeMap<String, String>,
        body: Option<&[u8]>,
    ) -> Result<Exchange>;

    /// Opens a `GET` stream and reads whole lines until `read.frames`
    /// frames have come or `read.timeout_ms` has passed. A status other than
    /// 200 is read whole, as by `send`.
    ///
    /// # Errors
    /// Fails on transport errors (not on HTTP error statuses or the timeout).
    fn stream(
        &self,
        url: &str,
        headers: &BTreeMap<String, String>,
        read: &StreamRead,
    ) -> Result<Exchange>;

    /// Pauses between the attempts of a waiting step.
    fn pause(&self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

/// A response's headers by lower-case name, a repeated name's values
/// joined with `", "` in the order received (Q129).
#[must_use]
pub fn join_repeated(headers: &ureq::http::HeaderMap) -> BTreeMap<String, String> {
    headers
        .keys()
        .map(|k| {
            let values: Vec<&str> = headers
                .get_all(k)
                .iter()
                .map(|v| v.to_str().unwrap_or_default())
                .collect();
            (k.as_str().to_ascii_lowercase(), values.join(", "))
        })
        .collect()
}

/// Plain HTTP via ureq.
pub struct HttpTransport {
    agent: ureq::Agent,
}

impl Default for HttpTransport {
    fn default() -> Self {
        let config = ureq::Agent::config_builder()
            .http_status_as_error(false)
            // A redirect is an answer to record, not to follow.
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(30)))
            .build();
        Self {
            agent: ureq::Agent::new_with_config(config),
        }
    }
}

impl Transport for HttpTransport {
    fn send(
        &self,
        method: &str,
        url: &str,
        headers: &BTreeMap<String, String>,
        body: Option<&[u8]>,
    ) -> Result<Exchange> {
        let mut request = ureq::http::Request::builder().method(method).uri(url);
        for (k, v) in headers {
            request = request.header(k, v);
        }
        let request = request.body(body.unwrap_or_default().to_vec())?;
        let mut response = self
            .agent
            .run(request)
            .with_context(|| format!("{method} {url}"))?;
        let headers = join_repeated(response.headers());
        let status = response.status().as_u16();
        let bytes = response.body_mut().read_to_vec()?;
        let body = decode_body(
            response
                .headers()
                .get("content-encoding")
                .and_then(|v| v.to_str().ok()),
            bytes,
        )?;
        Ok(Exchange {
            status,
            headers,
            body,
        })
    }

    fn stream(
        &self,
        url: &str,
        headers: &BTreeMap<String, String>,
        read: &StreamRead,
    ) -> Result<Exchange> {
        let mut request = ureq::http::Request::builder().method("GET").uri(url);
        for (k, v) in headers {
            request = request.header(k, v);
        }
        let request = self
            .agent
            .configure_request(request.body(())?)
            // The body's budget ends the read; the global timeout only
            // bounds a server that never answers.
            .timeout_global(Some(
                Duration::from_millis(read.timeout_ms) + Duration::from_secs(30),
            ))
            .timeout_recv_body(Some(Duration::from_millis(read.timeout_ms)))
            .build();
        let mut response = self
            .agent
            .run(request)
            .with_context(|| format!("GET {url}"))?;
        let status = response.status().as_u16();
        let headers = join_repeated(response.headers());
        let body = if status == 200 {
            read_lines(&mut response.body_mut().as_reader(), read.frames)?
        } else {
            response.body_mut().read_to_vec()?
        };
        Ok(Exchange {
            status,
            headers,
            body,
        })
    }
}

/// Whether a read ended at its timeout: the socket's, or ureq's body
/// budget (which it wraps in an `io::Error` of kind `Other`).
fn is_timeout(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::TimedOut
        || e.get_ref()
            .and_then(|inner| inner.downcast_ref::<ureq::Error>())
            .is_some_and(|inner| matches!(inner, ureq::Error::Timeout(_)))
}

/// The whole lines `reader` gives until `frames` of them are frames (not
/// the `{}` heartbeat), it ends, or it times out.
fn read_lines(reader: &mut dyn std::io::Read, frames: Option<usize>) -> Result<Vec<u8>> {
    let mut pending = Vec::new();
    let mut body = Vec::new();
    let mut seen = 0;
    let mut chunk = [0_u8; 8192];
    loop {
        let n = match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if is_timeout(&e) => break,
            Err(e) => return Err(e).context("reading the stream"),
        };
        pending.extend_from_slice(chunk.get(..n).unwrap_or_default());
        while let Some(end) = pending.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = pending.drain(..=end).collect();
            let text = line.trim_ascii();
            if !text.is_empty() && text != b"{}" {
                seen += 1;
            }
            body.extend_from_slice(&line);
            if frames.is_some_and(|want| seen >= want) {
                return Ok(body);
            }
        }
    }
    Ok(body)
}

/// `bytes` decoded per their `Content-Encoding`: gzip, or deflate as raw
/// DEFLATE (RFC 1951, as the reference sends it); other codings are taken
/// as they are.
///
/// # Errors
/// Fails when the body does not decode.
pub fn decode_body(coding: Option<&str>, bytes: Vec<u8>) -> Result<Vec<u8>> {
    use std::io::Read as _;
    let mut out = Vec::new();
    match coding {
        Some("gzip") => {
            flate2::read::GzDecoder::new(bytes.as_slice()).read_to_end(&mut out)?;
        }
        Some("deflate") => {
            flate2::read::DeflateDecoder::new(bytes.as_slice()).read_to_end(&mut out)?;
        }
        _ => out = bytes,
    }
    Ok(out)
}

/// A response body as recorded: parsed JSON, `{"text": …}`, or
/// `{"bytes": <length>}` when it is not UTF-8.
fn body_value(bytes: &[u8]) -> Value {
    std::str::from_utf8(bytes).map_or_else(|_| json!({ "bytes": bytes.len() }), parse_body)
}

/// Standard base64 with padding, as HTTP `Digest` headers carry it.
pub(crate) fn base64_std(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// The shape of a snapshot archive (docs/protocol/snapshot.md §1): its
/// files in order, `meta.json`'s keys and `Version`, whether every file
/// matches `SHA256SUMS`, and whether `digest` (a `Digest` header,
/// `sha-256=<base64>`) is the archive's. `{"archive": {"error": true}}` when
/// it is not a gzip tar with a JSON `meta.json`.
#[must_use]
pub fn summarise_archive(bytes: &[u8], digest: Option<&str>) -> Value {
    use sha2::Digest as _;
    let digest_ok =
        digest == Some(format!("sha-256={}", base64_std(&sha2::Sha256::digest(bytes))).as_str());
    let Some(files) = archive_files(bytes) else {
        return json!({ "archive": { "error": true } });
    };
    let meta = files
        .iter()
        .find(|(name, _)| name == "meta.json")
        .and_then(|(_, data)| serde_json::from_slice::<Map<String, Value>>(data).ok());
    let Some(meta) = meta else {
        return json!({ "archive": { "error": true } });
    };
    let sums = files
        .iter()
        .find(|(name, _)| name == "SHA256SUMS")
        .map(|(_, data)| String::from_utf8_lossy(data).into_owned());
    let sums_ok = sums.is_some_and(|sums| {
        let listed: Vec<(&str, &str)> = sums
            .lines()
            .filter_map(|line| line.split_once("  "))
            .collect();
        files
            .iter()
            .filter(|(name, _)| name != "SHA256SUMS")
            .all(|(name, data)| {
                let hex = sha2::Sha256::digest(data)
                    .iter()
                    .fold(String::new(), |mut hex, b| {
                        let _ = write!(hex, "{b:02x}");
                        hex
                    });
                listed.contains(&(hex.as_str(), name.as_str()))
            })
    });
    json!({ "archive": {
        "files": files.iter().map(|(name, _)| name.clone()).collect::<Vec<_>>(),
        "meta_keys": meta.keys().collect::<Vec<_>>(),
        "version": meta.get("Version").cloned().unwrap_or(Value::Null),
        "sums_ok": sums_ok,
        "digest_ok": digest_ok,
    }})
}

/// The files of a gzip tar, in order, or `None` when it is not one.
fn archive_files(bytes: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    use std::io::Read as _;
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(bytes));
    let mut files = Vec::new();
    for entry in archive.entries().ok()? {
        let mut entry = entry.ok()?;
        let name = entry.path().ok()?.to_string_lossy().into_owned();
        let mut data = Vec::new();
        entry.read_to_end(&mut data).ok()?;
        files.push((name, data));
    }
    (!files.is_empty()).then_some(files)
}

/// A JSON object's keys in the order the text has them (`serde_json`'s
/// map sorts them).
struct OrderedKeys(Vec<String>);

impl<'de> Deserialize<'de> for OrderedKeys {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Keys;
        impl<'de> serde::de::Visitor<'de> for Keys {
            type Value = OrderedKeys;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<OrderedKeys, A::Error> {
                let mut keys = Vec::new();
                while let Some((k, serde::de::IgnoredAny)) =
                    map.next_entry::<String, serde::de::IgnoredAny>()?
                {
                    keys.push(k);
                }
                Ok(OrderedKeys(keys))
            }
        }
        d.deserialize_map(Keys)
    }
}

static GO_TIME: LazyLock<Regex> =
    LazyLock::new(|| compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d0 \+0000 UTC$"));

/// A metrics answer as its shape (plan H17): for go-metrics' JSON, the
/// top-level keys in order, whether `Timestamp` is a 10-second interval
/// start in Go's `time.String` form, and each gauge whose name starts with
/// one of `prefixes` (its label keys and value); for Prometheus text, each
/// family whose dotted name starts with a prefix (its type, the label keys
/// and value of its first sample). `{"metrics": {"error": true}}` for
/// anything else.
#[must_use]
pub fn summarise_metrics(body: &[u8], prefixes: &[String]) -> Value {
    let wanted = |name: &str| prefixes.iter().any(|p| name.starts_with(p.as_str()));
    if let (Ok(OrderedKeys(keys)), Ok(Value::Object(map))) = (
        serde_json::from_slice::<OrderedKeys>(body),
        serde_json::from_slice::<Value>(body),
    ) {
        let gauges: Map<String, Value> = map
            .get("Gauges")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|g| {
                let name = g.get("Name")?.as_str()?;
                wanted(name).then(|| {
                    let labels: Vec<&String> = g
                        .get("Labels")
                        .and_then(Value::as_object)
                        .map(|l| l.keys().collect())
                        .unwrap_or_default();
                    let value = g
                        .get("Value")
                        .and_then(Value::as_f64)
                        .map_or(Value::Null, Value::from);
                    (name.to_owned(), json!({ "labels": labels, "value": value }))
                })
            })
            .collect();
        let timestamp_ok = map
            .get("Timestamp")
            .and_then(Value::as_str)
            .is_some_and(|t| GO_TIME.is_match(t));
        return json!({ "metrics": { "keys": keys, "timestamp_ok": timestamp_ok, "gauges": gauges } });
    }
    let Ok(text) = std::str::from_utf8(body) else {
        return json!({ "metrics": { "error": true } });
    };
    if !text.contains("# TYPE ") {
        return json!({ "metrics": { "error": true } });
    }
    let underscored: Vec<String> = prefixes.iter().map(|p| p.replace('.', "_")).collect();
    let mut families = Map::new();
    let mut types = HashMap::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            if let Some((name, kind)) = rest.split_once(' ') {
                types.insert(name.to_owned(), kind.to_owned());
            }
            continue;
        }
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let (series, value) = line.rsplit_once(' ').unwrap_or((line, ""));
        let (name, labels) = match series.split_once('{') {
            Some((name, labels)) => (name, labels.trim_end_matches('}')),
            None => (series, ""),
        };
        if families.contains_key(name) || !underscored.iter().any(|p| name.starts_with(p.as_str()))
        {
            continue;
        }
        let mut keys: Vec<&str> = labels
            .split(',')
            .filter_map(|l| l.split_once('=').map(|(k, _)| k))
            .collect();
        keys.sort_unstable();
        let value = value.parse::<f64>().map_or(Value::Null, Value::from);
        families.insert(
            name.to_owned(),
            json!({ "type": types.get(name), "labels": keys, "value": value }),
        );
    }
    json!({ "metrics": { "families": families } })
}

/// The request body of `step`: its `body` with `${var}`s substituted, or
/// the bytes of its `body_file` under `root`.
///
/// # Errors
/// Fails on an unknown variable, an unreadable file, or a step with both.
pub fn request_body(
    step: &Step,
    root: &Path,
    vars: &BTreeMap<String, String>,
) -> Result<Option<Vec<u8>>> {
    match (&step.body, &step.body_file) {
        (Some(_), Some(_)) => bail!("step {:?}: body and body_file together", step.name),
        (Some(body), None) => Ok(Some(substitute(body, vars)?.into_bytes())),
        (None, Some(file)) => {
            let path = confined(root, file)
                .with_context(|| format!("step {:?}: body_file {file}", step.name))?;
            Ok(Some(std::fs::read(&path).with_context(|| {
                format!("step {:?}: reading {}", step.name, path.display())
            })?))
        }
        (None, None) => Ok(None),
    }
}

/// `file` joined to `root`, refusing absolute paths, `..` and symlinks that leave `root`.
fn confined(root: &Path, file: &str) -> Result<std::path::PathBuf> {
    use std::path::Component;
    let relative = Path::new(file);
    if !relative
        .components()
        .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
    {
        bail!("{file} must be relative to the root without `..`");
    }
    let path = root.join(relative);
    let real = path
        .canonicalize()
        .with_context(|| format!("resolving {}", path.display()))?;
    if !real.starts_with(root.canonicalize()?) {
        bail!("{file} resolves outside the root ({})", real.display());
    }
    Ok(real)
}

/// A streamed body as recorded: `{"stream": [<line>, …]}`, each line as
/// [`parse_body`] reads it, a frame's `Events` sorted by `Topic`, `Type`
/// and `Key` (their order within a frame differs between runs).
#[must_use]
pub fn stream_body(bytes: &[u8]) -> Value {
    let lines = String::from_utf8_lossy(bytes)
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(parse_body)
        .collect();
    let mut body = json!({ "stream": Value::Array(lines) });
    sort_events(&mut body);
    body
}

/// Sorts the `Events` of each frame of a `{"stream": […]}` body by
/// `Topic`, `Type` and `Key`. [`record`] sorts again after normalising, so
/// that events tying on `Topic` and `Type` are ordered by their normalised
/// keys, not by random UUIDs.
fn sort_events(body: &mut Value) {
    let frames = body
        .get_mut("stream")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten();
    for frame in frames {
        if let Some(events) = frame.get_mut("Events").and_then(Value::as_array_mut) {
            events.sort_by_cached_key(|e| {
                ["Topic", "Type", "Key"].map(|k| e.get(k).map(Value::to_string))
            });
        }
    }
}

fn parse_body(text: &str) -> Value {
    if text.is_empty() {
        return Value::Null;
    }
    serde_json::from_str(text).unwrap_or_else(|_| json!({ "text": text }))
}

/// Runs a scenario against `base_url` and returns the normalised recording.
///
/// # Errors
/// Fails on transport errors, unexpected statuses, failed captures or unknown variables.
pub fn record(scenario: &Scenario, base_url: &str, transport: &dyn Transport) -> Result<Value> {
    let mut vars = BTreeMap::new();
    let mut steps = Vec::new();
    let keep: BTreeSet<&str> = scenario
        .normalize
        .headers
        .iter()
        .map(String::as_str)
        .collect();
    for step in &scenario.steps {
        let path = substitute(&step.path, &vars)?;
        let headers = step
            .headers
            .iter()
            .map(|(k, v)| Ok((k.clone(), substitute(v, &vars)?)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        let body = request_body(step, &scenario.root, &vars)?;
        let url = format!("{}{path}", base_url.trim_end_matches('/'));
        let exchange = match &step.stream {
            Some(_) if step.wait.is_some() => {
                bail!("step {:?}: a stream step cannot wait", step.name)
            }
            Some(read) if step.method == "GET" => transport.stream(&url, &headers, read)?,
            Some(_) => bail!("step {:?}: a stream step only sends GET", step.name),
            None => send_until(
                step,
                &scenario.index_header,
                transport,
                &url,
                &headers,
                body.as_deref(),
            )?,
        };
        if let Some(expected) = step.expect_status
            && expected != exchange.status
        {
            bail!(
                "step {:?}: expected status {expected}, got {}: {}",
                step.name,
                exchange.status,
                String::from_utf8_lossy(&exchange.body)
            );
        }
        let parsed = body_value(&exchange.body);
        for (name, pointer) in &step.capture {
            let value =
                capture(&parsed, pointer).with_context(|| format!("step {:?}", step.name))?;
            vars.insert(name.clone(), value);
        }
        let body_form = if step.stream.is_some() && exchange.status == 200 {
            stream_body(&exchange.body)
        } else if !step.metrics.is_empty() {
            summarise_metrics(&exchange.body, &step.metrics)
        } else if step.archive {
            summarise_archive(
                &exchange.body,
                exchange.headers.get("digest").map(String::as_str),
            )
        } else if step.raw {
            json!({ "raw": String::from_utf8_lossy(&exchange.body) })
        } else {
            parsed
        };
        let request_form = match (&step.body_file, &body) {
            (Some(file), _) => Some(json!({ "file": file })),
            (None, Some(bytes)) => Some(body_value(bytes)),
            (None, None) => None,
        };
        let response_body = match exchange.headers.get("content-encoding") {
            Some(coding) => json!({ "encoding": coding, "body": body_form }),
            None => body_form,
        };
        let recorded_headers: Map<String, Value> = exchange
            .headers
            .into_iter()
            .filter(|(k, _)| keep.contains(k.as_str()))
            .map(|(k, v)| (k, Value::String(v)))
            .collect();
        steps.push(json!({
            "name": step.name,
            "request": { "method": step.method, "path": if step.path_template { &step.path } else { &path }, "body": request_form },
            "response": { "status": exchange.status, "headers": recorded_headers, "body": response_body },
        }));
    }
    let mut recording = json!({ "scenario": scenario.name, "steps": steps });
    normalize(&mut recording, &scenario.normalize);
    let recorded = recording
        .get_mut("steps")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten();
    scenario
        .steps
        .iter()
        .zip(recorded)
        .filter(|(step, _)| step.stream.is_some())
        .filter_map(|(_, recorded)| recorded.pointer_mut("/response/body"))
        .for_each(sort_events);
    Ok(recording)
}

/// Sends a step's request, repeating it while its `wait` condition is unmet.
fn send_until(
    step: &Step,
    index_header: &str,
    transport: &dyn Transport,
    url: &str,
    headers: &BTreeMap<String, String>,
    body: Option<&[u8]>,
) -> Result<Exchange> {
    let mut attempt = 1;
    loop {
        let exchange = transport.send(&step.method, url, headers, body)?;
        let Some(wait) = &step.wait else {
            return Ok(exchange);
        };
        let parsed = body_value(&exchange.body);
        let found = parsed.pointer(&wait.pointer).cloned();
        let later = wait.index_above.as_ref().is_none_or(|pointer| {
            let header = exchange.headers.get(index_header);
            let index = header.and_then(|h| h.parse::<u64>().ok());
            let above = parsed.pointer(pointer).and_then(index_value);
            index.zip(above).is_some_and(|(index, above)| index > above)
        });
        let apart = wait.gap.as_ref().is_none_or(|gap| gap.holds(&parsed));
        if found.as_ref() == Some(&wait.equals) && later && apart {
            return Ok(exchange);
        }
        if attempt >= wait.attempts {
            let (above, last_index) = wait.index_above.as_ref().map_or_else(
                || (String::new(), String::new()),
                |p| {
                    let seen = exchange.headers.get(index_header);
                    (
                        format!(" with an index above {p}"),
                        format!(", index {}", seen.map_or("missing", String::as_str)),
                    )
                },
            );
            let (gap, last_gap) = wait.gap.as_ref().map_or_else(
                || (String::new(), String::new()),
                |g| {
                    let seen = |p: &str| {
                        parsed
                            .pointer(p)
                            .map_or_else(|| "missing".to_owned(), Value::to_string)
                    };
                    (
                        format!(
                            " with {} at least {} above {}",
                            g.pointer, g.at_least, g.from
                        ),
                        format!(
                            ", {} {}, {} {}",
                            g.pointer,
                            seen(&g.pointer),
                            g.from,
                            seen(&g.from)
                        ),
                    )
                },
            );
            bail!(
                "step {:?}: {} did not become {}{above}{gap} after {attempt} attempts (last: {}{last_index}{last_gap})",
                step.name,
                wait.pointer,
                wait.equals,
                found.map_or_else(|| "missing".to_owned(), |v| v.to_string())
            );
        }
        attempt += 1;
        transport.pause(Duration::from_millis(wait.interval_ms));
    }
}

fn index_value(value: &Value) -> Option<u64> {
    match value {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

fn collect_indexes(value: &Value, keys: &BTreeSet<&str>, out: &mut BTreeSet<u64>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if keys.contains(k.as_str())
                    && let Some(n) = index_value(v).filter(|n| *n > 0)
                {
                    out.insert(n);
                }
                collect_indexes(v, keys, out);
            }
        }
        Value::Array(items) => items.iter().for_each(|v| collect_indexes(v, keys, out)),
        _ => {}
    }
}

struct Normalizer<'a> {
    rules: &'a Normalize,
    volatile_keys: BTreeSet<&'a str>,
    time_keys: BTreeSet<&'a str>,
    index_keys: BTreeSet<&'a str>,
    index_rank: HashMap<u64, usize>,
    uuids: HashMap<String, usize>,
}

impl Normalizer<'_> {
    fn string(&mut self, s: &str) -> String {
        let mut out = s.to_owned();
        if !self.rules.keep_uuids {
            let uuids = &mut self.uuids;
            out = UUID
                .replace_all(&out, |c: &regex::Captures<'_>| {
                    let next = uuids.len() + 1;
                    let n = *uuids.entry(c[0].to_ascii_lowercase()).or_insert(next);
                    format!("<uuid:{n}>")
                })
                .into_owned();
        }
        if self.rules.addresses {
            out = ADDR.replace_all(&out, "<addr>").into_owned();
        }
        for pattern in &self.rules.volatile_patterns {
            out = pattern.replace_all(&out, "<volatile>").into_owned();
        }
        out
    }

    fn value(&mut self, key: Option<&str>, value: &mut Value) {
        if let Some(key) = key {
            if self.volatile_keys.contains(key) {
                *value = Value::String("<volatile>".into());
                return;
            }
            let is_set = index_value(value).is_some_and(|n| n > 0)
                || matches!(value, Value::String(s) if !s.is_empty() && s != "0");
            if self.time_keys.contains(key) && is_set {
                *value = Value::String("<time>".into());
                return;
            }
            if self.index_keys.contains(key)
                && let Some(rank) = index_value(value).and_then(|n| self.index_rank.get(&n))
            {
                *value = Value::String(format!("<index:{rank}>"));
                return;
            }
        }
        match value {
            Value::String(s) => *s = self.string(s),
            Value::Array(items) => items.iter_mut().for_each(|v| self.value(None, v)),
            Value::Object(map) => {
                for (k, v) in map.iter_mut() {
                    self.value(Some(k.as_str()), v);
                }
            }
            _ => {}
        }
    }
}

/// Normalises a recording in place.
pub fn normalize(recording: &mut Value, rules: &Normalize) {
    order_stream_events(recording);
    let index_keys: BTreeSet<&str> = rules.index_keys.iter().map(String::as_str).collect();
    let mut indexes = BTreeSet::new();
    collect_indexes(recording, &index_keys, &mut indexes);
    let mut normalizer = Normalizer {
        rules,
        volatile_keys: rules.volatile_keys.iter().map(String::as_str).collect(),
        time_keys: rules.time_keys.iter().map(String::as_str).collect(),
        index_rank: indexes.into_iter().zip(1..).collect(),
        index_keys,
        uuids: HashMap::new(),
    };
    normalizer.value(None, recording);
}

/// Orders the events of each stream frame by their payload with UUIDs
/// masked, so that UUIDs first seen in one frame are numbered by what their
/// events say, not by the raw order of random IDs. The sort is stable and
/// runs before UUIDs are numbered; `sort_events` orders by the numbered keys
/// afterwards.
fn order_stream_events(value: &mut Value) {
    match value {
        Value::Object(map) => {
            if let Some(frames) = map.get_mut("stream").and_then(Value::as_array_mut) {
                for frame in frames {
                    if let Some(events) = frame.get_mut("Events").and_then(Value::as_array_mut) {
                        events.sort_by_cached_key(|e| {
                            UUID.replace_all(&e.to_string(), "<uuid>").into_owned()
                        });
                    }
                }
            }
            map.values_mut().for_each(order_stream_events);
        }
        Value::Array(items) => items.iter_mut().for_each(order_stream_events),
        _ => {}
    }
}

/// Differences between a recording and a replay, both normalised with the
/// scenario's current rules first. Normalisation leaves placeholders
/// (`<uuid:n>`, `<time>`, `<index:n>`, `<volatile>`) as they are, so a
/// recording made before a rule existed compares as one made after it.
#[must_use]
pub fn compare(recorded: &Value, replayed: &Value, rules: &Normalize) -> Vec<String> {
    let mut recorded = recorded.clone();
    let mut replayed = replayed.clone();
    normalize(&mut recorded, rules);
    normalize(&mut replayed, rules);
    diff(&recorded, &replayed)
}

fn escape_pointer(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

fn describe(value: &Value) -> String {
    let text = value.to_string();
    if text.len() > 80 {
        format!(
            "{}…",
            &text[..text.char_indices().nth(79).map_or(text.len(), |(i, _)| i)]
        )
    } else {
        text
    }
}

/// Structural differences between two recordings, as JSON-pointer lines.
#[must_use]
pub fn diff(expected: &Value, actual: &Value) -> Vec<String> {
    let mut out = Vec::new();
    diff_at("", expected, actual, &mut out);
    out
}

fn diff_at(path: &str, expected: &Value, actual: &Value, out: &mut Vec<String>) {
    match (expected, actual) {
        (Value::Object(a), Value::Object(b)) => {
            for (k, va) in a {
                let p = format!("{path}/{}", escape_pointer(k));
                match b.get(k) {
                    Some(vb) => diff_at(&p, va, vb, out),
                    None => out.push(format!("{p}: missing")),
                }
            }
            for k in b.keys().filter(|k| !a.contains_key(*k)) {
                out.push(format!("{path}/{}: unexpected", escape_pointer(k)));
            }
        }
        (Value::Array(a), Value::Array(b)) => {
            if a.len() != b.len() {
                out.push(format!(
                    "{path}: expected {} items, got {}",
                    a.len(),
                    b.len()
                ));
            }
            for (i, (va, vb)) in a.iter().zip(b).enumerate() {
                diff_at(&format!("{path}/{i}"), va, vb, out);
            }
        }
        (a, b) if a != b => out.push(format!(
            "{path}: expected {}, got {}",
            describe(a),
            describe(b)
        )),
        _ => {}
    }
}

/// Writes a recording as pretty JSON with a trailing newline.
///
/// # Errors
/// Fails on I/O errors.
pub fn write(path: &Path, recording: &Value) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut text = serde_json::to_string_pretty(recording)?;
    text.push('\n');
    std::fs::write(path, text).with_context(|| format!("writing {}", path.display()))
}

/// Reads a recording.
///
/// # Errors
/// Fails if the file cannot be read or parsed.
pub fn read(path: &Path) -> Result<Value> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    type Seen = Vec<(String, String, BTreeMap<String, String>, Option<String>)>;
    type Reply<'a> = (u16, &'a [(&'a str, &'a str)], &'a str);

    /// Replies from a queue and records the requests it saw.
    struct Fake {
        replies: RefCell<Vec<Exchange>>,
        seen: RefCell<Seen>,
    }

    impl Fake {
        fn new(replies: Vec<Reply<'_>>) -> Self {
            let replies = replies
                .into_iter()
                .rev()
                .map(|(status, headers, body)| Exchange {
                    status,
                    headers: headers
                        .iter()
                        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                        .collect(),
                    body: body.as_bytes().to_vec(),
                })
                .collect();
            Self {
                replies: RefCell::new(replies),
                seen: RefCell::default(),
            }
        }
    }

    impl Fake {
        fn with_bytes(status: u16, headers: &[(&str, &str)], bytes: Vec<u8>) -> Self {
            Self {
                replies: RefCell::new(vec![Exchange {
                    status,
                    headers: headers
                        .iter()
                        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                        .collect(),
                    body: bytes,
                }]),
                seen: RefCell::default(),
            }
        }
    }

    impl Transport for Fake {
        fn send(
            &self,
            method: &str,
            url: &str,
            headers: &BTreeMap<String, String>,
            body: Option<&[u8]>,
        ) -> Result<Exchange> {
            self.seen.borrow_mut().push((
                method.into(),
                url.into(),
                headers.clone(),
                body.map(|b| String::from_utf8_lossy(b).into_owned()),
            ));
            self.replies.borrow_mut().pop().context("no reply queued")
        }

        fn stream(
            &self,
            url: &str,
            headers: &BTreeMap<String, String>,
            read: &StreamRead,
        ) -> Result<Exchange> {
            self.seen.borrow_mut().push((
                "STREAM".into(),
                url.into(),
                headers.clone(),
                Some(format!("{read:?}")),
            ));
            self.replies.borrow_mut().pop().context("no reply queued")
        }

        fn pause(&self, duration: Duration) {
            self.seen.borrow_mut().push((
                "PAUSE".into(),
                format!("{duration:?}"),
                BTreeMap::new(),
                None,
            ));
        }
    }

    fn scenario(text: &str) -> Scenario {
        let mut scenario: Scenario = toml::from_str(text).unwrap();
        scenario.index_header = "x-nomad-index".to_owned();
        scenario
    }

    const UUID_A: &str = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0";
    const UUID_B: &str = "ffffffff-0000-1111-2222-333333333333";

    // req: CR-2 (a step can send a repository file as its raw body; `body`
    // and `body_file` together are refused)
    #[test]
    fn a_body_file_is_sent_as_bytes() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("blob.bin"), [0x1f, 0x8b, 0xff, 0x00]).unwrap();
        let s = scenario(
            "name = \"f\"\n[[step]]\nname = \"a\"\nmethod = \"PUT\"\npath = \"/\"\nbody_file = \"blob.bin\"\n",
        );
        let vars = BTreeMap::new();
        assert_eq!(
            request_body(&s.steps[0], root.path(), &vars).unwrap(),
            Some(vec![0x1f, 0x8b, 0xff, 0x00])
        );
        let both = scenario(
            "name = \"f\"\n[[step]]\nname = \"a\"\npath = \"/\"\nbody = \"{}\"\nbody_file = \"blob.bin\"\n",
        );
        assert!(request_body(&both.steps[0], root.path(), &vars).is_err());
        let missing = scenario(
            "name = \"f\"\n[[step]]\nname = \"a\"\npath = \"/\"\nbody_file = \"nope.bin\"\n",
        );
        assert!(request_body(&missing.steps[0], root.path(), &vars).is_err());

        // The recording names the file, and the transport gets its bytes.
        let mut s = s;
        s.root = root.path().to_path_buf();
        let fake = Fake::new(vec![(200, &[], "")]);
        let rec = record(&s, "http://x", &fake).unwrap();
        assert_eq!(
            rec["steps"][0]["request"]["body"],
            json!({"file": "blob.bin"})
        );
        assert_eq!(
            fake.seen.borrow()[0].3.as_deref(),
            Some(String::from_utf8_lossy(&[0x1f, 0x8b, 0xff, 0x00]).as_ref())
        );
    }

    fn capture_snapshot() -> Vec<u8> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        std::fs::read(root.join("fixtures/wire/rpc/nomad-2.0.7/snapshot.snap")).unwrap()
    }

    fn digest_of(bytes: &[u8]) -> String {
        use sha2::Digest as _;
        let sum = sha2::Sha256::digest(bytes);
        format!("sha-256={}", base64_std(&sum))
    }

    // req: CR-2 (a snapshot archive is recorded as its shape: files in
    // order, meta.json's keys and version, whether the sums and the Digest
    // header match; never its volatile bytes)
    #[test]
    fn archives_are_summarised() {
        let snap = capture_snapshot();
        let good = digest_of(&snap);
        let summary = summarise_archive(&snap, Some(&good));
        assert_eq!(
            summary,
            json!({"archive": {
                "files": ["meta.json", "state.bin", "SHA256SUMS"],
                "meta_keys": ["Configuration", "ConfigurationIndex", "ID", "Index", "Peers", "Size", "Term", "Version"],
                "version": 1,
                "sums_ok": true,
                "digest_ok": true,
            }})
        );
        let bad = summarise_archive(&snap, Some("sha-256=AAAA"));
        assert_eq!(bad["archive"]["digest_ok"], false);
        assert_eq!(
            summarise_archive(&snap, None)["archive"]["digest_ok"],
            false
        );
        // Not an archive at all.
        assert_eq!(
            summarise_archive(b"garbage", None),
            json!({"archive": {"error": true}})
        );
        // A tar without meta.json, and one whose meta.json is not JSON.
        for (name, data) in [("SHA256SUMS", &b""[..]), ("meta.json", &b"not json"[..])] {
            let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(
                Vec::new(),
                flate2::Compression::default(),
            ));
            let mut header = tar::Header::new_ustar();
            header.set_size(data.len() as u64);
            header.set_cksum();
            tar.append_data(&mut header, name, data).unwrap();
            let bytes = tar.into_inner().unwrap().finish().unwrap();
            assert_eq!(
                summarise_archive(&bytes, None),
                json!({"archive": {"error": true}}),
                "{name}"
            );
        }

        // Through a recording, from bytes that are not UTF-8.
        let s = scenario(
            "name = \"s\"\n[[step]]\nname = \"save\"\npath = \"/v1/operator/snapshot\"\narchive = true\n",
        );
        let fake = Fake::with_bytes(200, &[("digest", &good)], snap.clone());
        let rec = record(&s, "http://x", &fake).unwrap();
        assert_eq!(rec["steps"][0]["response"]["body"], summary);
        // A binary body of a step that is not an archive keeps its length.
        let s = scenario("name = \"s\"\n[[step]]\nname = \"bin\"\npath = \"/\"\n");
        let fake = Fake::with_bytes(200, &[], vec![0xff, 0xfe, 0x00]);
        let rec = record(&s, "http://x", &fake).unwrap();
        assert_eq!(rec["steps"][0]["response"]["body"], json!({"bytes": 3}));
    }

    // req: CR-2 (a scenario names the compose profile it is recorded
    // against; the default is the dev reference)
    #[test]
    fn the_profile_is_read() {
        let with = scenario(
            "name = \"p\"\nprofile = \"reference-server\"\n[[step]]\nname = \"a\"\npath = \"/\"\n",
        );
        assert_eq!(with.profile(), "reference-server");
        let without = scenario("name = \"p\"\n[[step]]\nname = \"a\"\npath = \"/\"\n");
        assert_eq!(without.profile(), "reference");
    }

    // req: CR-2 (a metrics answer is recorded as its shape and the values
    // of the gauges a scenario names, JSON or Prometheus text; plan H17)
    #[test]
    fn metrics_are_summarised() {
        let prefixes = vec![
            "nomad.nomad.broker.".to_owned(),
            "nomad.raft.peers".to_owned(),
        ];
        let json_body = br#"{"Counters":[],"Gauges":[
            {"Labels":{"host":"h"},"Name":"nomad.nomad.broker.total_ready","Value":0.0},
            {"Labels":{"host":"h"},"Name":"nomad.raft.peers","Value":1.0},
            {"Labels":{"host":"h"},"Name":"nomad.runtime.num_goroutines","Value":178.0}],
            "Points":[],"PrecisionGauges":[],"Samples":[],"Timestamp":"2026-12-16 09:36:30 +0000 UTC"}"#;
        assert_eq!(
            summarise_metrics(json_body, &prefixes),
            json!({"metrics": {
                "keys": ["Counters", "Gauges", "Points", "PrecisionGauges", "Samples", "Timestamp"],
                "timestamp_ok": true,
                "gauges": {
                    "nomad.nomad.broker.total_ready": {"labels": ["host"], "value": 0.0},
                    "nomad.raft.peers": {"labels": ["host"], "value": 1.0},
                },
            }})
        );
        let rfc = br#"{"Gauges":[],"Timestamp":"2026-12-16T09:36:30Z"}"#;
        assert_eq!(
            summarise_metrics(rfc, &prefixes)["metrics"]["timestamp_ok"],
            false
        );
        let text = b"# HELP go_goroutines x\n# TYPE go_goroutines gauge\ngo_goroutines 9\n\
            # HELP nomad_nomad_broker_total_ready nomad_nomad_broker_total_ready\n\
            # TYPE nomad_nomad_broker_total_ready gauge\n\
            nomad_nomad_broker_total_ready{host=\"h\"} 0\n";
        assert_eq!(
            summarise_metrics(text, &prefixes),
            json!({"metrics": {"families": {
                "nomad_nomad_broker_total_ready": {"type": "gauge", "labels": ["host"], "value": 0.0},
            }}})
        );
        assert_eq!(
            summarise_metrics(b"<html>", &prefixes),
            json!({"metrics": {"error": true}})
        );
        for odd in [&b"[1]"[..], &[0xff, 0xfe][..]] {
            assert_eq!(
                summarise_metrics(odd, &prefixes),
                json!({"metrics": {"error": true}})
            );
        }
        // A family without labels, read once; a TYPE line without a kind.
        let bare = b"# TYPE broken
# TYPE nomad_raft_peers gauge

nomad_raft_peers 1
nomad_raft_peers{a=\"b\"} 2
nomad_raft_peersx
";
        assert_eq!(
            summarise_metrics(bare, &prefixes)["metrics"]["families"],
            json!({
                "nomad_raft_peers": {"type": "gauge", "labels": [], "value": 1.0},
                "nomad_raft_peersx": {"type": null, "labels": [], "value": null},
            })
        );

        // Through a recording.
        let s = scenario(
            "name = \"m\"\n[[step]]\nname = \"m\"\npath = \"/v1/metrics\"\nmetrics = [\"nomad.raft.peers\"]\n",
        );
        let fake = Fake::with_bytes(200, &[], json_body.to_vec());
        let rec = record(&s, "http://x", &fake).unwrap();
        assert_eq!(
            rec["steps"][0]["response"]["body"]["metrics"]["gauges"],
            json!({"nomad.raft.peers": {"labels": ["host"], "value": 1.0}})
        );
    }

    // req: CR-2 (a step whose path carries a captured index records the
    // path as written, so the index's shift between runs is no difference)
    #[test]
    fn template_paths_record_the_template() {
        let s = scenario(
            r#"
name = "t"
[[step]]
name = "a"
path = "/v1/a"
capture = { idx = "/Index" }
[[step]]
name = "b"
path = "/v1/b?next_token=${idx}"
path_template = true
[[step]]
name = "c"
path = "/v1/c?next_token=${idx}"
"#,
        );
        let fake = Fake::new(vec![
            (200, &[], r#"{"Index": 21}"#),
            (200, &[], "{}"),
            (200, &[], "{}"),
        ]);
        let rec = record(&s, "http://x", &fake).unwrap();
        assert_eq!(
            rec["steps"][1]["request"]["path"],
            "/v1/b?next_token=${idx}"
        );
        assert_eq!(rec["steps"][2]["request"]["path"], "/v1/c?next_token=21");
        assert_eq!(fake.seen.borrow()[1].1, "http://x/v1/b?next_token=21");
    }

    /// Reads the rest of the request once the reply is out: a server that
    /// closes with unread bytes resets the connection, and the client may
    /// see the reset instead of the reply.
    fn drain(mut stream: std::net::TcpStream) {
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let _ = std::io::copy(&mut stream, &mut std::io::sink());
    }

    // req: CR-2 (a redirect is recorded as the reference answers it, not
    // followed: H11 Task 44)
    // req: CR-2 (a binary gzip answer arrives decoded, whatever its bytes)
    #[test]
    fn binary_gzip_answers_are_decoded() {
        use std::io::{Read as _, Write as _};
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&[0xff, 0x00, 0xfe]).unwrap();
        let gz = gz.finish().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0_u8; 1024];
            let _ = stream.read(&mut buf).unwrap();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\
                 Vary: Accept-Encoding\r\nVary: Origin\r\nConnection: close\r\n\r\n",
                gz.len()
            )
            .unwrap();
            stream.write_all(&gz).unwrap();
            drain(stream);
        });
        let reply = HttpTransport::default()
            .send(
                "PUT",
                &format!("http://{addr}/s"),
                &BTreeMap::new(),
                Some(&[1, 2]),
            )
            .unwrap();
        server.join().unwrap();
        assert_eq!(reply.body, [0xff, 0x00, 0xfe]);
        assert_eq!(reply.headers["content-encoding"], "gzip");
        assert_eq!(reply.headers["vary"], "Accept-Encoding, Origin");
    }

    // req: CR-2 (a repeated response header is kept as one value, its
    // lines joined with ", " in order; plan Q129)
    #[test]
    fn repeated_headers_are_joined_in_order() {
        use ureq::http::{HeaderMap, HeaderValue};
        let mut repeated = HeaderMap::new();
        repeated.append("vary", HeaderValue::from_static("Accept-Encoding"));
        repeated.append("vary", HeaderValue::from_static("Origin"));
        repeated.append("Content-Type", HeaderValue::from_static("text/plain"));
        assert_eq!(
            join_repeated(&repeated),
            BTreeMap::from([
                ("content-type".to_owned(), "text/plain".to_owned()),
                ("vary".to_owned(), "Accept-Encoding, Origin".to_owned()),
            ])
        );
        let mut single = HeaderMap::new();
        single.append("vary", HeaderValue::from_static("Origin"));
        assert_eq!(
            join_repeated(&single),
            BTreeMap::from([("vary".to_owned(), "Origin".to_owned())])
        );
    }

    #[test]
    fn redirects_are_recorded_not_followed() {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0_u8; 1024];
            let _ = stream.read(&mut buf).unwrap();
            let body = "<a href=\"/v1/job/\">Temporary Redirect</a>.\n\n";
            write!(
                stream,
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: /v1/job/\r\n\
                 Content-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
            drain(stream);
        });
        let reply = HttpTransport::default()
            .send(
                "GET",
                &format!("http://{addr}/v1/job"),
                &BTreeMap::new(),
                None,
            )
            .unwrap();
        server.join().unwrap();
        assert_eq!(reply.status, 307);
        assert_eq!(reply.headers["location"], "/v1/job/");
        assert_eq!(
            reply.body,
            b"<a href=\"/v1/job/\">Temporary Redirect</a>.\n\n"
        );
    }

    #[test]
    fn waiting_steps_repeat_until_the_pointer_matches() {
        let s = scenario(
            r#"
name = "w"
[[step]]
name = "alloc"
path = "/v1/a"
wait = { pointer = "/0/Status", equals = "running", interval_ms = 5 }
"#,
        );
        let fake = Fake::new(vec![
            (200, &[], r#"[{"Status":"pending"}]"#),
            (200, &[], "[]"),
            (200, &[], r#"[{"Status":"running"}]"#),
        ]);
        let rec = record(&s, "http://x", &fake).unwrap();
        assert_eq!(rec["steps"][0]["response"]["body"][0]["Status"], "running");
        let seen: Vec<String> = fake.seen.borrow().iter().map(|r| r.0.clone()).collect();
        assert_eq!(seen, ["GET", "PAUSE", "GET", "PAUSE", "GET"]);
        assert_eq!(fake.seen.borrow()[1].1, "5ms");

        let s = scenario(
            r#"
name = "w"
[[step]]
name = "alloc"
path = "/v1/a"
wait = { pointer = "/Status", equals = "running", attempts = 2 }
"#,
        );
        let fake = Fake::new(vec![
            (200, &[], r#"{"Status":"pending"}"#),
            (200, &[], "{}"),
        ]);
        assert_eq!(
            record(&s, "http://x", &fake).unwrap_err().to_string(),
            r#"step "alloc": /Status did not become "running" after 2 attempts (last: missing)"#
        );
        let fake = Fake::new(vec![(200, &[], r#"{"Status":"dead"}"#)]);
        let s = scenario(
            r#"
name = "w"
[[step]]
name = "alloc"
path = "/v1/a"
wait = { pointer = "/Status", equals = "running", attempts = 1 }
"#,
        );
        assert!(
            record(&s, "http://x", &fake)
                .unwrap_err()
                .to_string()
                .ends_with(r#"after 1 attempts (last: "dead")"#)
        );
    }

    #[test]
    fn waiting_steps_can_wait_for_a_later_index() {
        let s = scenario(
            r#"
name = "w"
[[step]]
name = "blocked"
path = "/v1/e"
wait = { pointer = "/0/Status", equals = "blocked", index_above = "/0/ModifyIndex", interval_ms = 5 }
"#,
        );
        let fake = Fake::new(vec![
            (
                200,
                &[("x-nomad-index", "18")],
                r#"[{"Status":"blocked","ModifyIndex":18}]"#,
            ),
            (200, &[], r#"[{"Status":"blocked","ModifyIndex":18}]"#),
            (
                200,
                &[("x-nomad-index", "19")],
                r#"[{"Status":"blocked","ModifyIndex":18}]"#,
            ),
        ]);
        let rec = record(&s, "http://x", &fake).unwrap();
        assert_eq!(rec["steps"][0]["response"]["body"][0]["ModifyIndex"], 18);
        let seen: Vec<String> = fake.seen.borrow().iter().map(|r| r.0.clone()).collect();
        assert_eq!(seen, ["GET", "PAUSE", "GET", "PAUSE", "GET"]);

        let fake = Fake::new(vec![(
            200,
            &[("x-nomad-index", "18")],
            r#"[{"Status":"blocked","ModifyIndex":18}]"#,
        )]);
        let s = scenario(
            r#"
name = "w"
[[step]]
name = "blocked"
path = "/v1/e"
wait = { pointer = "/0/Status", equals = "blocked", index_above = "/0/ModifyIndex", attempts = 1 }
"#,
        );
        assert_eq!(
            record(&s, "http://x", &fake).unwrap_err().to_string(),
            r#"step "blocked": /0/Status did not become "blocked" with an index above /0/ModifyIndex after 1 attempts (last: "blocked", index 18)"#
        );
    }

    // req: CR-2 (a wait can count an object's writes from its creation,
    // whatever its absolute index: the dev reference's node is `ready` one
    // write after its creation and re-registered one write later)
    #[test]
    fn waiting_steps_can_wait_for_a_gap() {
        let s = scenario(
            r#"
name = "w"
[[step]]
name = "node"
path = "/v1/nodes"
wait = { pointer = "/0/Status", equals = "ready", interval_ms = 5, gap = { pointer = "/0/ModifyIndex", from = "/0/CreateIndex", at_least = 2 } }
"#,
        );
        let fake = Fake::new(vec![
            (
                200,
                &[],
                r#"[{"Status":"initializing","CreateIndex":8,"ModifyIndex":10}]"#,
            ),
            (
                200,
                &[],
                r#"[{"Status":"ready","CreateIndex":8,"ModifyIndex":9}]"#,
            ),
            (
                200,
                &[],
                r#"[{"Status":"ready","CreateIndex":8,"ModifyIndex":"x"}]"#,
            ),
            (200, &[], r#"[{"Status":"ready","ModifyIndex":10}]"#),
            (
                200,
                &[],
                r#"[{"Status":"ready","CreateIndex":11,"ModifyIndex":10}]"#,
            ),
            (
                200,
                &[],
                r#"[{"Status":"ready","CreateIndex":8,"ModifyIndex":10}]"#,
            ),
        ]);
        let rec = record(&s, "http://x", &fake).unwrap();
        assert_eq!(rec["steps"][0]["response"]["body"][0]["ModifyIndex"], 10);
        let gets = fake.seen.borrow().iter().filter(|r| r.0 == "GET").count();
        assert_eq!(gets, 6);

        let s = scenario(
            r#"
name = "w"
[[step]]
name = "node"
path = "/v1/nodes"
wait = { pointer = "/0/Status", equals = "ready", attempts = 1, gap = { pointer = "/0/ModifyIndex", from = "/0/CreateIndex", at_least = 2 } }
"#,
        );
        let fake = Fake::new(vec![(
            200,
            &[],
            r#"[{"Status":"ready","CreateIndex":8,"ModifyIndex":9}]"#,
        )]);
        assert_eq!(
            record(&s, "http://x", &fake).unwrap_err().to_string(),
            r#"step "node": /0/Status did not become "ready" with /0/ModifyIndex at least 2 above /0/CreateIndex after 1 attempts (last: "ready", /0/ModifyIndex 9, /0/CreateIndex 8)"#
        );
        // A number left out is named as missing.
        let fake = Fake::new(vec![(200, &[], r#"[{"Status":"ready","ModifyIndex":9}]"#)]);
        assert_eq!(
            record(&s, "http://x", &fake).unwrap_err().to_string(),
            r#"step "node": /0/Status did not become "ready" with /0/ModifyIndex at least 2 above /0/CreateIndex after 1 attempts (last: "ready", /0/ModifyIndex 9, /0/CreateIndex missing)"#
        );
    }

    #[test]
    fn substitution_and_capture() {
        let vars = BTreeMap::from([("id".to_owned(), "42".to_owned())]);
        assert_eq!(
            substitute("/v1/x/${id}?a=${id}", &vars).unwrap(),
            "/v1/x/42?a=42"
        );
        assert_eq!(substitute("plain", &vars).unwrap(), "plain");
        assert_eq!(
            substitute("${nope}", &vars).unwrap_err().to_string(),
            "unknown variable ${nope}"
        );

        let body = json!({"Eval": {"ID": "e1", "Index": 7}});
        assert_eq!(capture(&body, "/Eval/ID").unwrap(), "e1");
        assert_eq!(capture(&body, "/Eval/Index").unwrap(), "7");
        assert!(capture(&body, "/Missing").is_err());
    }

    // req: CR-2
    #[test]
    fn records_steps_with_captures_and_normalisation() {
        let s = scenario(
            r#"
            name = "demo"
            [normalize]
            time_keys = ["SubmitTime"]
            index_keys = ["ModifyIndex", "x-index"]
            headers = ["x-index"]
            addresses = true
            [[step]]
            name = "create"
            method = "PUT"
            path = "/v1/things"
            headers = { "X-Token" = "secret" }
            body = '{"Name": "a"}'
            expect_status = 200
            capture = { id = "/ID" }
            [[step]]
            name = "read"
            path = "/v1/thing/${id}"
            "#,
        );
        let fake = Fake::new(vec![
            (
                200,
                &[("x-index", "17"), ("date", "now")],
                &format!(r#"{{"ID": "{UUID_A}", "ModifyIndex": 17}}"#),
            ),
            (
                200,
                &[("x-index", "19")],
                &format!(
                    r#"{{"ID": "{UUID_A}", "Other": "{UUID_B}", "ModifyIndex": 19, "SubmitTime": 1700000000, "Leader": "10.0.0.1:4647"}}"#
                ),
            ),
        ]);
        let recording = record(&s, "http://ref:4646/", &fake).unwrap();

        let seen = fake.seen.borrow();
        assert_eq!(seen[0].1, "http://ref:4646/v1/things");
        assert_eq!(seen[0].2.get("X-Token").map(String::as_str), Some("secret"));
        assert_eq!(seen[1].1, format!("http://ref:4646/v1/thing/{UUID_A}"));

        let read = &recording["steps"][1];
        assert_eq!(read["request"]["path"], "/v1/thing/<uuid:1>");
        assert_eq!(read["response"]["body"]["ID"], "<uuid:1>");
        assert_eq!(read["response"]["body"]["Other"], "<uuid:2>");
        assert_eq!(read["response"]["body"]["ModifyIndex"], "<index:2>");
        assert_eq!(read["response"]["body"]["SubmitTime"], "<time>");
        assert_eq!(read["response"]["body"]["Leader"], "<addr>");
        assert_eq!(read["response"]["headers"], json!({"x-index": "<index:2>"}));
        let create = &recording["steps"][0];
        assert_eq!(create["request"]["body"], json!({"Name": "a"}));
        assert_eq!(
            create["response"]["headers"],
            json!({"x-index": "<index:1>"})
        );
        assert_eq!(read["request"]["body"], Value::Null);
    }

    #[test]
    fn unexpected_status_and_bad_capture_fail() {
        let s =
            scenario("name = \"x\"\n[[step]]\nname = \"a\"\npath = \"/\"\nexpect_status = 200\n");
        let err = record(&s, "http://h", &Fake::new(vec![(500, &[], "boom")])).unwrap_err();
        assert!(
            err.to_string()
                .contains("expected status 200, got 500: boom"),
            "{err}"
        );

        let s = scenario(
            "name = \"x\"\n[[step]]\nname = \"a\"\npath = \"/\"\ncapture = { id = \"/ID\" }\n",
        );
        let err = record(&s, "http://h", &Fake::new(vec![(200, &[], "{}")])).unwrap_err();
        assert!(
            format!("{err:#}").contains("capture /ID not found"),
            "{err:#}"
        );

        let s = scenario("name = \"x\"\n[[step]]\nname = \"a\"\npath = \"/${missing}\"\n");
        assert!(record(&s, "http://h", &Fake::new(vec![])).is_err());
        let s = scenario(
            "name = \"x\"\n[[step]]\nname = \"a\"\npath = \"/\"\nheaders = { A = \"${missing}\" }\n",
        );
        assert!(record(&s, "http://h", &Fake::new(vec![])).is_err());
        let s =
            scenario("name = \"x\"\n[[step]]\nname = \"a\"\npath = \"/\"\nbody = \"${missing}\"\n");
        assert!(record(&s, "http://h", &Fake::new(vec![])).is_err());
        let s = scenario("name = \"x\"\n[[step]]\nname = \"a\"\npath = \"/\"\n");
        assert!(record(&s, "http://h", &Fake::new(vec![])).is_err());
    }

    #[test]
    fn bodies_that_are_not_json_are_kept_as_text() {
        assert_eq!(parse_body(""), Value::Null);
        assert_eq!(parse_body("not json"), json!({"text": "not json"}));
        assert_eq!(parse_body("[1]"), json!([1]));
    }

    #[test]
    fn normalisation_keeps_zero_and_respects_options() {
        let rules = Normalize {
            time_keys: vec!["T".into()],
            index_keys: vec!["I".into()],
            keep_uuids: true,
            ..Normalize::default()
        };
        let mut v = json!({"T": 0, "I": 0, "U": UUID_A, "A": "10.0.0.1:1", "E": "", "S": "0", "Nested": [{"T": "2026-01-01T00:00:00Z"}]});
        normalize(&mut v, &rules);
        assert_eq!(
            v,
            json!({"T": 0, "I": 0, "U": UUID_A, "A": "10.0.0.1:1", "E": "", "S": "0", "Nested": [{"T": "<time>"}]})
        );
        let mut empty_time = json!({"T": ""});
        normalize(&mut empty_time, &rules);
        assert_eq!(empty_time, json!({"T": ""}));
    }

    #[test]
    fn volatile_keys_are_masked() {
        let rules = Normalize {
            volatile_keys: vec!["Took".into()],
            ..Normalize::default()
        };
        let mut v = json!({"Took": 123, "Nested": [{"Took": "x", "Kept": 1}]});
        normalize(&mut v, &rules);
        assert_eq!(
            v,
            json!({"Took": "<volatile>", "Nested": [{"Took": "<volatile>", "Kept": 1}]})
        );
    }

    // req: API-007 (generated IDs that carry a time, as a periodic or
    // dispatched child job's, are masked where they appear in a string)
    #[test]
    fn volatile_patterns_are_masked() {
        let s = scenario(
            r#"
name = "v"
[normalize]
volatile_patterns = ['periodic-\d+', 'dispatch-\d+-[0-9a-f]{8}']
[[step]]
name = "a"
path = "/"
"#,
        );
        let mut v = json!({"Key": "p/periodic-1765900000", "FilterKeys": ["d/dispatch-1765900000-0a1b2c3d", "cf"]});
        normalize(&mut v, &s.normalize);
        assert_eq!(
            v,
            json!({"Key": "p/<volatile>", "FilterKeys": ["d/<volatile>", "cf"]})
        );
        let bad: Result<Scenario, _> =
            toml::from_str("name = \"v\"\nstep = []\n[normalize]\nvolatile_patterns = ['(']\n");
        assert!(bad.is_err());
    }

    #[test]
    fn index_ranks_follow_numeric_order() {
        let rules = Normalize {
            index_keys: vec!["I".into()],
            ..Normalize::default()
        };
        let mut v = json!([{"I": 30}, {"I": "10"}, {"I": 20}, {"I": 30}, {"I": true}]);
        normalize(&mut v, &rules);
        assert_eq!(
            v,
            json!([{"I": "<index:3>"}, {"I": "<index:1>"}, {"I": "<index:2>"}, {"I": "<index:3>"}, {"I": true}])
        );
    }

    // req: CR-2 (a recording made before a volatile rule existed still
    // compares equal to a replay normalised under it)
    #[test]
    fn replay_normalizes_the_recorded_side() {
        let rules = Normalize {
            volatile_keys: vec!["Hash".into()],
            ..Normalize::default()
        };
        let recorded = json!({"Pool": {"Hash": "abc123", "Name": "p"}});
        let replayed = json!({"Pool": {"Hash": "<volatile>", "Name": "p"}});
        assert_eq!(compare(&recorded, &replayed, &rules), Vec::<String>::new());
        assert_eq!(
            compare(
                &recorded,
                &json!({"Pool": {"Hash": "x", "Name": "q"}}),
                &rules
            )
            .len(),
            1
        );
    }

    // req: CR-2 (normalisation is idempotent on its own placeholders)
    #[test]
    fn normalizing_twice_changes_nothing() {
        let rules = Normalize {
            time_keys: vec!["T".into()],
            index_keys: vec!["I".into()],
            volatile_keys: vec!["V".into()],
            ..Normalize::default()
        };
        let mut v = json!({"T": 5, "I": 7, "V": "x", "U": UUID_A, "W": UUID_B, "J": 9, "path": format!("/x/{UUID_A}")});
        normalize(&mut v, &rules);
        let once = v.clone();
        normalize(&mut v, &rules);
        assert_eq!(v, once);
    }

    // req: API-007 (UUIDs first seen in one frame are numbered by their
    // events' payloads, not by the raw order)
    #[test]
    fn uuids_first_seen_in_one_frame_number_by_payload() {
        let frame = |first: &str, second: &str| {
            json!({"steps": [{"response": {"body": {"stream": [{"Events": [
                {"Topic": "Evaluation", "Type": "EvaluationUpdated", "Key": first, "Payload": {"Status": if first == UUID_A { "blocked" } else { "pending" }}},
                {"Topic": "Evaluation", "Type": "EvaluationUpdated", "Key": second, "Payload": {"Status": if second == UUID_A { "blocked" } else { "pending" }}},
            ], "Index": 3}]}}}]})
        };
        let mut forward = frame(UUID_A, UUID_B);
        let mut reversed = frame(UUID_B, UUID_A);
        normalize(&mut forward, &Normalize::default());
        normalize(&mut reversed, &Normalize::default());
        assert_eq!(forward, reversed);
        let events = &forward["steps"][0]["response"]["body"]["stream"][0]["Events"];
        assert_eq!(events[0]["Payload"]["Status"], "blocked");
        assert_eq!(events[0]["Key"], "<uuid:1>");
        assert_eq!(events[1]["Key"], "<uuid:2>");
    }

    #[test]
    fn uuids_are_numbered_case_insensitively_in_order_of_appearance() {
        let mut v = json!({"a": UUID_B, "b": format!("/x/{}", UUID_A.to_uppercase()), "c": UUID_A});
        normalize(&mut v, &Normalize::default());
        assert_eq!(
            v,
            json!({"a": "<uuid:1>", "b": "/x/<uuid:2>", "c": "<uuid:2>"})
        );
    }

    #[test]
    fn diff_reports_paths() {
        let a = json!({"x": 1, "y": [1, 2], "z": {"k/~": "a"}, "gone": true});
        let b = json!({"x": 2, "y": [1], "z": {"k/~": "b"}, "new": null});
        assert_eq!(
            diff(&a, &b),
            vec![
                "/gone: missing",
                "/x: expected 1, got 2",
                "/y: expected 2 items, got 1",
                "/z/k~1~0: expected \"a\", got \"b\"",
                "/new: unexpected",
            ]
        );
        assert_eq!(diff(&a, &a), Vec::<String>::new());
        let long = Value::String("é".repeat(100));
        assert!(diff(&long, &Value::Null)[0].contains('…'));
    }

    #[test]
    fn read_write_and_load_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out/rec.json");
        write(&path, &json!({"a": 1})).unwrap();
        assert!(std::fs::read_to_string(&path).unwrap().ends_with("}\n"));
        assert_eq!(read(&path).unwrap(), json!({"a": 1}));
        assert!(read(&dir.path().join("none.json")).is_err());
        std::fs::write(dir.path().join("bad.json"), "{").unwrap();
        assert!(read(&dir.path().join("bad.json")).is_err());
        assert!(write(Path::new(""), &json!(null)).is_err());

        std::fs::write(
            dir.path().join("s.toml"),
            "name = \"s\"\n[[step]]\nname = \"a\"\npath = \"/\"\n",
        )
        .unwrap();
        let s = Scenario::load(&dir.path().join("s.toml")).unwrap();
        assert_eq!(
            (
                s.name.as_str(),
                s.steps[0].method.as_str(),
                s.description.as_str()
            ),
            ("s", "GET", "")
        );
        assert!(Scenario::load(&dir.path().join("none.toml")).is_err());
        std::fs::write(dir.path().join("bad.toml"), "name = 1").unwrap();
        assert!(Scenario::load(&dir.path().join("bad.toml")).is_err());
    }

    // req: CR-2 (a raw step keeps the body's exact text, trailing newline
    // included; addresses and UUIDs in it are still normalised)
    #[test]
    fn raw_bodies_keep_their_text() {
        let s = scenario(
            r#"
name = "r"
[normalize]
addresses = true
[[step]]
name = "peers"
path = "/v1/status/peers?pretty"
raw = true
[[step]]
name = "parsed"
path = "/v1/status/peers"
"#,
        );
        let fake = Fake::new(vec![
            (200, &[], "[\n    \"10.0.0.1:4647\"\n]\n"),
            (200, &[], "[\"10.0.0.1:4647\"]"),
        ]);
        let rec = record(&s, "http://x", &fake).unwrap();
        assert_eq!(
            rec["steps"][0]["response"]["body"],
            json!({"raw": "[\n    \"<addr>\"\n]\n"})
        );
        assert_eq!(rec["steps"][1]["response"]["body"], json!(["<addr>"]));
    }

    // req: CR-2 (gzip and raw deflate bodies are decoded; the recording
    // marks the coding next to the decoded body, raw or parsed)
    #[test]
    fn compressed_bodies_are_decoded_and_marked() {
        use std::io::Write as _;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"[1]").unwrap();
        let gz = gz.finish().unwrap();
        let mut deflated =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        deflated.write_all(b"job not found").unwrap();
        let deflated = deflated.finish().unwrap();
        assert_eq!(decode_body(Some("gzip"), gz).unwrap(), b"[1]");
        assert_eq!(
            decode_body(Some("deflate"), deflated).unwrap(),
            b"job not found"
        );
        assert_eq!(decode_body(None, b"plain".to_vec()).unwrap(), b"plain");
        assert_eq!(decode_body(Some("br"), b"x".to_vec()).unwrap(), b"x");
        assert!(decode_body(Some("gzip"), b"not gzip".to_vec()).is_err());
        assert_eq!(
            decode_body(None, vec![0xff, 0xfe]).unwrap(),
            [0xff, 0xfe],
            "binary bodies are kept"
        );

        let s = scenario(
            r#"
name = "c"
[normalize]
headers = ["content-encoding"]
[[step]]
name = "list"
path = "/v1/jobs"
headers = { "Accept-Encoding" = "gzip" }
[[step]]
name = "text"
path = "/v1/job/gone"
raw = true
"#,
        );
        let fake = Fake::new(vec![
            (200, &[("content-encoding", "gzip")], "[1]"),
            (404, &[("content-encoding", "deflate")], "job not found"),
        ]);
        let rec = record(&s, "http://x", &fake).unwrap();
        assert_eq!(
            rec["steps"][0]["response"]["body"],
            json!({"encoding": "gzip", "body": [1]})
        );
        assert_eq!(
            rec["steps"][0]["response"]["headers"]["content-encoding"],
            "gzip"
        );
        assert_eq!(
            rec["steps"][1]["response"]["body"],
            json!({"encoding": "deflate", "body": {"raw": "job not found"}})
        );
        assert_eq!(fake.seen.borrow()[0].2["Accept-Encoding"], "gzip");
    }

    // req: CR-2 (diff tells raw texts and codings apart)
    #[test]
    fn diff_compares_raw_and_encoded_forms() {
        let a = json!({"encoding": "gzip", "body": {"raw": "[]\n"}});
        assert_eq!(diff(&a, &a), Vec::<String>::new());
        let other_text = json!({"encoding": "gzip", "body": {"raw": "[]"}});
        assert_eq!(
            diff(&a, &other_text),
            ["/body/raw: expected \"[]\\n\", got \"[]\""]
        );
        let other_coding = json!({"encoding": "deflate", "body": {"raw": "[]\n"}});
        assert_eq!(diff(&a, &other_coding).len(), 1);
        assert_eq!(
            diff(&a, &json!({"raw": "[]\n"})).len(),
            3,
            "not encoded at all"
        );
    }

    /// Serves one streamed answer: the status line and headers, no
    /// `Content-Length` (the body runs until the connection closes, as the
    /// reference sends it), `lines` one by one, then the connection stays
    /// open for `open` before the server closes its side.
    fn stream_server(lines: Vec<String>, open: Duration) -> std::net::SocketAddr {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0_u8; 1024];
            let _ = stream.read(&mut buf).unwrap();
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                      Cache-Control: no-cache\r\nVary: Accept-Encoding\r\nVary: Origin\r\n\
                      Connection: close\r\n\r\n",
                )
                .unwrap();
            for line in lines {
                stream.write_all(format!("{line}\n").as_bytes()).unwrap();
                stream.flush().unwrap();
            }
            std::thread::sleep(open);
            drain(stream);
        });
        addr
    }

    fn frame(index: u64, topics: &[&str]) -> String {
        let events: Vec<Value> = topics
            .iter()
            .map(|t| json!({"Topic": t, "Type": "JobRegistered", "Key": "cf", "Index": index}))
            .collect();
        json!({"Events": events, "Index": index}).to_string()
    }

    // req: API-007 (a stream step reads until `frames` frames have come,
    // heartbeats not counted, and records each line)
    #[test]
    fn streams_are_read_to_a_frame_count() {
        let addr = stream_server(
            vec![
                "{}".into(),
                frame(10, &["Job"]),
                frame(11, &["Job"]),
                frame(12, &["Job"]),
            ],
            Duration::from_secs(10),
        );
        let s = scenario(
            "name = \"e\"\n[normalize]\nheaders = [\"content-type\", \"vary\"]\n[[step]]\nname = \"read\"\npath = \"/v1/event/stream\"\nheaders = { \"X-Nomad-Token\" = \"t\" }\nstream = { frames = 2, timeout_ms = 8000 }\n",
        );
        let started = std::time::Instant::now();
        let rec = record(&s, &format!("http://{addr}"), &HttpTransport::default()).unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
        let response = &rec["steps"][0]["response"];
        assert_eq!(response["status"], 200);
        assert_eq!(
            response["headers"],
            json!({"content-type": "application/json", "vary": "Accept-Encoding, Origin"})
        );
        assert_eq!(
            response["body"],
            json!({"stream": [
                {},
                {"Events": [{"Topic": "Job", "Type": "JobRegistered", "Key": "cf", "Index": 10}], "Index": 10},
                {"Events": [{"Topic": "Job", "Type": "JobRegistered", "Key": "cf", "Index": 11}], "Index": 11},
            ]})
        );
    }

    // req: API-007 (a stream that sends nothing more ends at the timeout,
    // which is no error)
    #[test]
    fn streams_end_at_the_timeout() {
        let addr = stream_server(vec!["{}".into()], Duration::from_secs(10));
        let s = scenario(
            "name = \"e\"\n[[step]]\nname = \"read\"\npath = \"/v1/event/stream\"\nstream = { timeout_ms = 400 }\n",
        );
        let started = std::time::Instant::now();
        let rec = record(&s, &format!("http://{addr}"), &HttpTransport::default()).unwrap();
        let took = started.elapsed();
        assert!(took >= Duration::from_millis(400), "{took:?}");
        assert!(took < Duration::from_secs(3), "{took:?}");
        assert_eq!(rec["steps"][0]["response"]["body"], json!({"stream": [{}]}));

        // A stream the server closes ends there; one that cannot connect fails.
        let addr = stream_server(vec!["{}".into(), frame(3, &["Job"])], Duration::ZERO);
        let read = StreamRead {
            frames: None,
            timeout_ms: 5000,
        };
        let started = std::time::Instant::now();
        let reply = HttpTransport::default()
            .stream(&format!("http://{addr}/"), &BTreeMap::new(), &read)
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(3));
        assert_eq!(
            reply.body,
            format!("{{}}\n{}\n", frame(3, &["Job"])).as_bytes()
        );
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let gone = closed.local_addr().unwrap();
        drop(closed);
        assert!(
            HttpTransport::default()
                .stream(&format!("http://{gone}/"), &BTreeMap::new(), &read)
                .is_err()
        );
    }

    // req: API-007 (a frame's events are recorded sorted by Topic, Type
    // and Key, as their order differs between runs: plan Q112)
    #[test]
    fn frame_events_are_sorted() {
        let s = scenario(
            "name = \"e\"\n[[step]]\nname = \"read\"\npath = \"/v1/event/stream?topic=Job\"\nstream = { frames = 1, timeout_ms = 1000 }\n",
        );
        let body = format!("{{}}\n{}\n", frame(7, &["Job", "Evaluation", "Deployment"]));
        let fake = Fake::new(vec![(200, &[], &body)]);
        let rec = record(&s, "http://x", &fake).unwrap();
        let topics: Vec<&Value> = rec["steps"][0]["response"]["body"]["stream"][1]["Events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| &e["Topic"])
            .collect();
        assert_eq!(topics, ["Deployment", "Evaluation", "Job"]);
        let seen = fake.seen.borrow();
        assert_eq!(seen[0].0, "STREAM");
        assert_eq!(seen[0].1, "http://x/v1/event/stream?topic=Job");
        assert_eq!(
            seen[0].3.as_deref(),
            Some("StreamRead { frames: Some(1), timeout_ms: 1000 }")
        );
        // Ties on Topic and Type go by Key; a line that is not JSON is text.
        let lines = [
            json!({"Events": [
                {"Topic": "Job", "Type": "JobRegistered", "Key": "b"},
                {"Topic": "Job", "Type": "JobDeregistered", "Key": "c"},
                {"Topic": "Job", "Type": "JobRegistered", "Key": "a"},
            ], "Index": 3})
            .to_string(),
            "oops".to_owned(),
        ];
        assert_eq!(
            stream_body(lines.join("\n").as_bytes()),
            json!({"stream": [
                {"Events": [
                    {"Topic": "Job", "Type": "JobDeregistered", "Key": "c"},
                    {"Topic": "Job", "Type": "JobRegistered", "Key": "a"},
                    {"Topic": "Job", "Type": "JobRegistered", "Key": "b"},
                ], "Index": 3},
                {"text": "oops"},
            ]})
        );
    }

    // req: API-007 (events that tie on Topic and Type are ordered by their
    // normalised Key, so random UUIDs do not reorder them between runs)
    #[test]
    fn frame_events_sort_by_normalised_keys() {
        let s = scenario(
            "name = \"e\"\n[[step]]\nname = \"ids\"\npath = \"/\"\n[[step]]\nname = \"read\"\npath = \"/s\"\nstream = { timeout_ms = 1000 }\n",
        );
        let ids = format!(r#"["{UUID_B}", "{UUID_A}"]"#);
        let line = json!({"Events": [
            {"Topic": "Evaluation", "Type": "EvaluationUpdated", "Key": UUID_A},
            {"Topic": "Evaluation", "Type": "EvaluationUpdated", "Key": UUID_B},
        ], "Index": 3})
        .to_string();
        let fake = Fake::new(vec![(200, &[], &ids), (200, &[], &line)]);
        let rec = record(&s, "http://x", &fake).unwrap();
        let keys: Vec<&Value> = rec["steps"][1]["response"]["body"]["stream"][0]["Events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| &e["Key"])
            .collect();
        assert_eq!(keys, ["<uuid:1>", "<uuid:2>"]);
    }

    // req: API-007 (a refused stream is recorded as any other answer; a
    // stream step only sends GET)
    #[test]
    fn a_stream_error_is_recorded_whole() {
        use std::io::{Read as _, Write as _};
        let s = scenario(
            "name = \"e\"\n[[step]]\nname = \"bad\"\npath = \"/v1/event/stream?index=abc\"\nstream = { timeout_ms = 1000 }\nexpect_status = 400\n",
        );
        let text = "Unable to parse index: strconv.Atoi: parsing \"abc\": invalid syntax";
        let fake = Fake::new(vec![(400, &[], text)]);
        let rec = record(&s, "http://x", &fake).unwrap();
        assert_eq!(
            rec["steps"][0]["response"],
            json!({"status": 400, "headers": {}, "body": {"text": text}})
        );

        // Through HTTP: the error's body is read whole, not as lines.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0_u8; 1024];
            let _ = stream.read(&mut buf).unwrap();
            write!(
                stream,
                "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\n\r\n{text}",
                text.len()
            )
            .unwrap();
            drain(stream);
        });
        let read = StreamRead {
            frames: None,
            timeout_ms: 5000,
        };
        let reply = HttpTransport::default()
            .stream(
                &format!("http://{addr}/v1/event/stream"),
                &BTreeMap::new(),
                &read,
            )
            .unwrap();
        server.join().unwrap();
        assert_eq!(reply.status, 400);
        assert_eq!(reply.body, text.as_bytes());

        let post = scenario(
            "name = \"e\"\n[[step]]\nname = \"post\"\nmethod = \"POST\"\npath = \"/v1/event/stream\"\nstream = { timeout_ms = 1000 }\n",
        );
        assert!(record(&post, "http://x", &Fake::new(vec![])).is_err());
    }

    // req: API-007 (a stream step with a `wait` is refused rather than the
    // wait silently ignored)
    #[test]
    fn a_stream_step_cannot_wait() {
        let s = scenario(
            "name = \"e\"\n[[step]]\nname = \"waits\"\npath = \"/v1/event/stream\"\nstream = { timeout_ms = 1000 }\nwait = { pointer = \"/Index\", equals = 1 }\n",
        );
        let err = record(&s, "http://x", &Fake::new(vec![])).unwrap_err();
        assert_eq!(err.to_string(), "step \"waits\": a stream step cannot wait");
    }

    /// Gives `data`, then fails with `kind`.
    struct Failing(Vec<u8>, std::io::ErrorKind);

    impl std::io::Read for Failing {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0.is_empty() {
                return Err(self.1.into());
            }
            let n = self.0.len().min(buf.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0.drain(..n);
            Ok(n)
        }
    }

    // req: API-007 (only a timeout ends a stream read quietly; a partial
    // line at the end is dropped; other read errors fail the step)
    #[test]
    fn stream_reads_end_quietly_only_at_a_timeout() {
        let data = b"{}\n{\"Index\":1}\n{\"In".to_vec();
        assert_eq!(
            read_lines(
                &mut Failing(data.clone(), std::io::ErrorKind::TimedOut),
                None
            )
            .unwrap(),
            b"{}\n{\"Index\":1}\n"
        );
        assert!(
            read_lines(
                &mut Failing(data, std::io::ErrorKind::ConnectionReset),
                None
            )
            .is_err()
        );
        let wrapped = std::io::Error::other(ureq::Error::Timeout(ureq::Timeout::RecvBody));
        assert!(is_timeout(&wrapped));
        assert!(!is_timeout(&std::io::Error::other(ureq::Error::BadUri(
            "x".into()
        ))));
        // Blank lines and heartbeats are kept but not counted.
        let mut lines: &[u8] = b"{}\n\n{\"Index\":1}\n{\"Index\":2}\n";
        assert_eq!(
            read_lines(&mut lines, Some(1)).unwrap(),
            b"{}\n\n{\"Index\":1}\n"
        );
    }
}
