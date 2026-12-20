//! Requirement → test traceability (spec 08 §4).
//!
//! Requirement IDs are defined in `docs/spec/*.md`, either as the first cell of
//! a table row (`| API-001 | …`) or in bold (`**STS-1**`). Tests reference them
//! with a comment tag: `// req: API-001` (Rust) or `# req: DEV-004` (shell/bats).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::LazyLock;

use anyhow::{Context, Result};
use regex::Regex;
use serde::Serialize;
use walkdir::WalkDir;

/// The tag marker, split so this file does not register itself.
pub const MARKER: &str = concat!("re", "q:");

/// Directories scanned for tags.
pub const SCAN_DIRS: [&str; 4] = ["crates", "xtask", "devenv/tests", "ui/tests"];

const ID: &str = r"[A-Z]{1,5}-\d{1,3}";

static TABLE_DEF: LazyLock<Regex> = LazyLock::new(|| compile(&format!(r"^\|\s*({ID})\s*\|")));
static BOLD_DEF: LazyLock<Regex> = LazyLock::new(|| compile(&format!(r"\*\*({ID})\b")));
static TAG: LazyLock<Regex> = LazyLock::new(|| {
    compile(&format!(
        r"(?://|#)\s*{}\s*({ID}(?:\s*,\s*{ID})*)",
        regex::escape(MARKER)
    ))
});
static ID_RE: LazyLock<Regex> = LazyLock::new(|| compile(ID));

#[allow(clippy::expect_used)] // the patterns are constants covered by tests
fn compile(pattern: &str) -> Regex {
    Regex::new(pattern).expect("valid regex")
}

/// A location in the repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Location {
    /// Path relative to the workspace root.
    pub path: String,
    /// 1-based line.
    pub line: usize,
}

/// A requirement and the tests that reference it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Requirement {
    /// Requirement ID.
    pub id: String,
    /// Where it is defined.
    pub defined_at: Location,
    /// Tagged tests.
    pub tests: Vec<Location>,
}

/// The full report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    /// Requirements in ID order.
    pub requirements: Vec<Requirement>,
    /// Tags referencing IDs that the spec does not define.
    pub unknown_tags: Vec<(String, Location)>,
}

/// Extracts requirement definitions from a spec file.
#[must_use]
pub fn definitions(path: &str, text: &str) -> Vec<(String, Location)> {
    let mut defs = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let loc = || Location {
            path: path.to_owned(),
            line: i + 1,
        };
        if let Some(c) = TABLE_DEF.captures(line) {
            defs.push((c[1].to_owned(), loc()));
        }
        for c in BOLD_DEF.captures_iter(line) {
            defs.push((c[1].to_owned(), loc()));
        }
    }
    defs
}

/// Extracts requirement tags from a source file.
#[must_use]
pub fn tags(path: &str, text: &str) -> Vec<(String, Location)> {
    let mut found = Vec::new();
    for (i, line) in text.lines().enumerate() {
        for c in TAG.captures_iter(line) {
            for id in ID_RE.find_iter(&c[1]) {
                found.push((
                    id.as_str().to_owned(),
                    Location {
                        path: path.to_owned(),
                        line: i + 1,
                    },
                ));
            }
        }
    }
    found
}

fn files(root: &Path, dir: &str, extensions: &[&str]) -> Vec<std::path::PathBuf> {
    WalkDir::new(root.join(dir))
        .sort_by_file_name()
        .into_iter()
        .filter_map(Result::ok)
        .map(walkdir::DirEntry::into_path)
        .filter(|p| {
            p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| extensions.contains(&e))
        })
        .collect()
}

fn relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Builds the report for the workspace at `root`.
///
/// # Errors
/// Fails if a file cannot be read.
pub fn build(root: &Path) -> Result<Report> {
    let mut defs: BTreeMap<String, Requirement> = BTreeMap::new();
    for file in files(root, "docs/spec", &["md"]) {
        let text = std::fs::read_to_string(&file)
            .with_context(|| format!("reading {}", file.display()))?;
        for (id, loc) in definitions(&relative(root, &file), &text) {
            defs.entry(id.clone()).or_insert(Requirement {
                id,
                defined_at: loc,
                tests: Vec::new(),
            });
        }
    }
    let mut unknown_tags = Vec::new();
    for dir in SCAN_DIRS {
        for file in files(root, dir, &["rs", "bats", "sh", "ts"]) {
            let text = std::fs::read_to_string(&file)
                .with_context(|| format!("reading {}", file.display()))?;
            for (id, loc) in tags(&relative(root, &file), &text) {
                match defs.get_mut(&id) {
                    Some(req) => req.tests.push(loc),
                    None => unknown_tags.push((id, loc)),
                }
            }
        }
    }
    Ok(Report {
        requirements: defs.into_values().collect(),
        unknown_tags,
    })
}

/// Violations: unknown tags, and required IDs (or ID prefixes ending in `-`) without tests.
#[must_use]
pub fn violations(report: &Report, require: &[String]) -> Vec<String> {
    // A repository without its own requirement definitions (shared crates, whose
    // requirements live in the products' specs) has nothing to check tags against.
    let unknown: &[_] = if report.requirements.is_empty() {
        &[]
    } else {
        &report.unknown_tags
    };
    let mut out: Vec<String> = unknown
        .iter()
        .map(|(id, loc)| {
            format!(
                "{}:{}: tag references undefined requirement {id}",
                loc.path, loc.line
            )
        })
        .collect();
    for pattern in require {
        let matching: Vec<&Requirement> = report
            .requirements
            .iter()
            .filter(|r| {
                if pattern.ends_with('-') {
                    r.id.starts_with(pattern.as_str())
                } else {
                    &r.id == pattern
                }
            })
            .collect();
        if matching.is_empty() {
            out.push(format!(
                "required requirement {pattern} is not defined in docs/spec"
            ));
        }
        out.extend(
            matching
                .into_iter()
                .filter(|r| r.tests.is_empty())
                .map(|r| {
                    format!(
                        "{} ({}:{}) has no tests",
                        r.id, r.defined_at.path, r.defined_at.line
                    )
                }),
        );
    }
    out
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Renders a self-contained HTML report.
#[must_use]
pub fn render_html(report: &Report, product: &str) -> String {
    let covered = report
        .requirements
        .iter()
        .filter(|r| !r.tests.is_empty())
        .count();
    let mut html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{} traceability</title>\
         <style>body{{font-family:system-ui,sans-serif;margin:2rem}}table{{border-collapse:collapse}}\
         td,th{{border:1px solid #ccc;padding:.25rem .5rem;text-align:left}}.none{{color:#b00}}</style></head>\
         <body><h1>Requirement traceability</h1><p>{covered} of {} requirements have tests.</p>\
         <table><thead><tr><th>ID</th><th>Defined</th><th>Tests</th></tr></thead><tbody>",
        escape(product),
        report.requirements.len()
    );
    for r in &report.requirements {
        let tests = if r.tests.is_empty() {
            "<span class=\"none\">none</span>".to_owned()
        } else {
            r.tests
                .iter()
                .map(|t| format!("{}:{}", escape(&t.path), t.line))
                .collect::<Vec<_>>()
                .join("<br>")
        };
        let _ = write!(
            html,
            "<tr><td>{}</td><td>{}:{}</td><td>{tests}</td></tr>",
            escape(&r.id),
            escape(&r.defined_at.path),
            r.defined_at.line
        );
    }
    html.push_str("</tbody></table></body></html>\n");
    html
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loc(path: &str, line: usize) -> Location {
        Location {
            path: path.into(),
            line,
        }
    }

    #[test]
    fn finds_table_and_bold_definitions() {
        let md = "| ID | x |\n| API-001 | text |\n- **STS-1** item and **STS-2 (note).**\n|API-2|no space|\n| G-1 | goal |\n";
        let ids: Vec<String> = definitions("s.md", md)
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        assert_eq!(ids, ["API-001", "STS-1", "STS-2", "API-2", "G-1"]);
        assert_eq!(definitions("s.md", md)[0].1, loc("s.md", 2));
    }

    #[test]
    fn finds_tags_in_rust_and_shell_comments() {
        let src = format!(
            "// {MARKER} ARC-7\n# {MARKER} DEV-004, DEV-010\nlet x = \"{MARKER} NOPE-1\";\n"
        );
        let found = tags("t.rs", &src);
        assert_eq!(
            found,
            vec![
                ("ARC-7".into(), loc("t.rs", 1)),
                ("DEV-004".into(), loc("t.rs", 2)),
                ("DEV-010".into(), loc("t.rs", 2)),
            ]
        );
    }

    fn workspace() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("docs/spec")).unwrap();
        std::fs::create_dir_all(root.join("crates/a/src")).unwrap();
        std::fs::create_dir_all(root.join("devenv/tests")).unwrap();
        std::fs::write(
            root.join("docs/spec/01.md"),
            "| ARC-1 | a |\n| ARC-2 | b |\n**DEV-1** c\n",
        )
        .unwrap();
        std::fs::write(root.join("docs/spec/02.md"), "| ARC-1 | duplicate |\n").unwrap();
        std::fs::write(
            root.join("crates/a/src/lib.rs"),
            format!("// {MARKER} ARC-1\n// {MARKER} XYZ-9\n"),
        )
        .unwrap();
        std::fs::write(
            root.join("devenv/tests/w.bats"),
            format!("# {MARKER} DEV-1\n"),
        )
        .unwrap();
        dir
    }

    // req: COV-1
    #[test]
    fn tags_are_not_checked_without_definitions() {
        let loc = |path: &str| Location {
            path: path.into(),
            line: 1,
        };
        let mut report = Report {
            requirements: vec![],
            unknown_tags: vec![("X-1".into(), loc("a.rs"))],
        };
        assert_eq!(violations(&report, &[]), Vec::<String>::new());
        assert_eq!(violations(&report, &["X-".into()]).len(), 1);
        report.requirements.push(Requirement {
            id: "Y-1".into(),
            defined_at: loc("s.md"),
            tests: vec![loc("a.rs")],
        });
        assert_eq!(violations(&report, &[]).len(), 1);
    }

    #[test]
    fn builds_report_and_violations() {
        let dir = workspace();
        let report = build(dir.path()).unwrap();
        let ids: Vec<&str> = report.requirements.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["ARC-1", "ARC-2", "DEV-1"]);
        assert_eq!(report.requirements[0].defined_at, loc("docs/spec/01.md", 1));
        assert_eq!(
            report.requirements[0].tests,
            vec![loc("crates/a/src/lib.rs", 1)]
        );
        assert_eq!(
            report.requirements[2].tests,
            vec![loc("devenv/tests/w.bats", 1)]
        );
        assert_eq!(
            report.unknown_tags,
            vec![("XYZ-9".into(), loc("crates/a/src/lib.rs", 2))]
        );

        let v = violations(&report, &["ARC-".into(), "DEV-1".into(), "NOPE-1".into()]);
        assert_eq!(
            v,
            vec![
                "crates/a/src/lib.rs:2: tag references undefined requirement XYZ-9",
                "ARC-2 (docs/spec/01.md:2) has no tests",
                "required requirement NOPE-1 is not defined in docs/spec",
            ]
        );
    }

    #[test]
    fn html_is_escaped_and_summarised() {
        let report = Report {
            requirements: vec![
                Requirement {
                    id: "A-1".into(),
                    defined_at: loc("<x>.md", 1),
                    tests: vec![loc("a&b.rs", 3)],
                },
                Requirement {
                    id: "A-2".into(),
                    defined_at: loc("y.md", 2),
                    tests: vec![],
                },
            ],
            unknown_tags: vec![],
        };
        let html = render_html(&report, "acme");
        assert!(html.contains("<title>acme traceability</title>"));
        assert!(html.contains("1 of 2 requirements"));
        assert!(html.contains("&lt;x&gt;.md:1"));
        assert!(html.contains("a&amp;b.rs:3"));
        assert!(html.contains("class=\"none\""));
        assert_eq!(escape("\"q\""), "&quot;q&quot;");
    }

    #[test]
    fn unreadable_files_are_errors() {
        let dir = workspace();
        std::fs::write(dir.path().join("crates/a/src/bad.rs"), [0xff]).unwrap();
        assert!(build(dir.path()).is_err());
        std::fs::write(dir.path().join("docs/spec/bad.md"), [0xff]).unwrap();
        assert!(build(dir.path()).is_err());
    }
}
