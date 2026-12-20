//! Per-crate coverage gate (spec 08 §3: COV-2, COV-3, COV-5).
//!
//! Input is `cargo llvm-cov report --json --summary-only`. Each file is
//! attributed to the workspace crate whose directory is its longest prefix.
//! Crates without instrumented code (skeletons) pass with "no code".

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// Maximum allowed drop against the baseline, in percentage points (COV-5).
pub const MAX_DROP_PP: f64 = 0.1;

/// Minimum line and branch coverage, in percent.
#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Threshold {
    /// Line coverage threshold.
    pub line: f64,
    /// Branch coverage threshold.
    pub branch: f64,
}

/// Thresholds from `coverage.toml`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Thresholds {
    /// Default for every crate.
    pub default: Threshold,
    /// Per-crate overrides.
    #[serde(default)]
    pub crates: BTreeMap<String, Threshold>,
}

impl Thresholds {
    /// Loads thresholds from TOML.
    ///
    /// # Errors
    /// Fails if the file cannot be read or parsed.
    pub fn load(path: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
    }

    /// The threshold that applies to `krate`.
    #[must_use]
    pub fn for_crate(&self, krate: &str) -> Threshold {
        self.crates.get(krate).copied().unwrap_or(self.default)
    }
}

/// An llvm-cov JSON export (only the fields used here).
#[derive(Debug, Deserialize)]
pub struct Report {
    /// Export data; llvm-cov emits one entry.
    pub data: Vec<ReportData>,
}

/// One export entry.
#[derive(Debug, Deserialize)]
pub struct ReportData {
    /// Per-file summaries.
    pub files: Vec<FileSummary>,
}

/// Summary for one source file.
#[derive(Debug, Deserialize)]
pub struct FileSummary {
    /// Absolute source path.
    pub filename: PathBuf,
    /// Counters.
    pub summary: Summary,
}

/// Coverage counters of one file.
#[derive(Debug, Deserialize)]
pub struct Summary {
    /// Line counters.
    pub lines: Counter,
    /// Branch counters (absent without `--branch`).
    #[serde(default)]
    pub branches: Counter,
}

/// A count/covered pair.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub struct Counter {
    /// Instrumented items.
    pub count: u64,
    /// Covered items.
    pub covered: u64,
}

impl Counter {
    fn add(&mut self, other: Counter) {
        self.count += other.count;
        self.covered += other.covered;
    }

    /// Percentage covered, or `None` if nothing is instrumented.
    #[must_use]
    #[allow(clippy::cast_precision_loss)] // counts are far below 2^52
    pub fn percent(self) -> Option<f64> {
        (self.count > 0).then(|| self.covered as f64 * 100.0 / self.count as f64)
    }
}

impl Report {
    /// Loads a report.
    ///
    /// # Errors
    /// Fails if the file cannot be read or parsed.
    pub fn load(path: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))
    }
}

/// Coverage result for one crate.
#[derive(Debug, Clone, PartialEq)]
pub struct CrateResult {
    /// Crate name.
    pub krate: String,
    /// Line counters.
    pub lines: Counter,
    /// Branch counters.
    pub branches: Counter,
    /// Threshold applied.
    pub threshold: Threshold,
    /// Gate failures (empty = pass).
    pub failures: Vec<String>,
}

/// Previously recorded coverage per crate (COV-5).
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct Baseline {
    /// Crate → percentages.
    pub crates: BTreeMap<String, BaselineEntry>,
}

/// Recorded percentages for one crate.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BaselineEntry {
    /// Line coverage percent.
    pub line: Option<f64>,
    /// Branch coverage percent.
    pub branch: Option<f64>,
}

impl Baseline {
    /// Loads the baseline if the file exists.
    ///
    /// # Errors
    /// Fails if the file exists but cannot be parsed.
    pub fn load_optional(path: &Path) -> Result<Option<Self>> {
        match std::fs::read_to_string(path) {
            Ok(text) => Ok(Some(
                serde_json::from_str(&text)
                    .with_context(|| format!("parsing {}", path.display()))?,
            )),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    /// Builds a baseline from gate results.
    #[must_use]
    pub fn from_results(results: &[CrateResult]) -> Self {
        Self {
            crates: results
                .iter()
                .map(|r| {
                    let entry = BaselineEntry {
                        line: r.lines.percent().map(round2),
                        branch: r.branches.percent().map(round2),
                    };
                    (r.krate.clone(), entry)
                })
                .collect(),
        }
    }

    /// Writes the baseline as pretty JSON.
    ///
    /// # Errors
    /// Fails on I/O errors.
    pub fn save(&self, path: &Path) -> Result<()> {
        let mut text = serde_json::to_string_pretty(self)?;
        text.push('\n');
        std::fs::write(path, text).with_context(|| format!("writing {}", path.display()))
    }
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

/// Attributes report files to crates and applies the gate.
#[must_use]
pub fn evaluate(
    report: &Report,
    crates: &[(String, PathBuf)],
    thresholds: &Thresholds,
    baseline: Option<&Baseline>,
) -> Vec<CrateResult> {
    let mut totals: BTreeMap<&str, (Counter, Counter)> = crates
        .iter()
        .map(|(name, _)| (name.as_str(), (Counter::default(), Counter::default())))
        .collect();

    for file in report.data.iter().flat_map(|d| &d.files) {
        let owner = crates
            .iter()
            .filter(|(_, dir)| file.filename.starts_with(dir))
            .max_by_key(|(_, dir)| dir.components().count());
        if let Some((name, _)) = owner
            && let Some((lines, branches)) = totals.get_mut(name.as_str())
        {
            lines.add(file.summary.lines);
            branches.add(file.summary.branches);
        }
    }

    totals
        .into_iter()
        .map(|(krate, (lines, branches))| {
            let threshold = thresholds.for_crate(krate);
            let mut failures = Vec::new();
            let previous = baseline.and_then(|b| b.crates.get(krate));
            check_metric(
                krate,
                "line",
                lines.percent(),
                threshold.line,
                previous.and_then(|p| p.line),
                &mut failures,
            );
            check_metric(
                krate,
                "branch",
                branches.percent(),
                threshold.branch,
                previous.and_then(|p| p.branch),
                &mut failures,
            );
            CrateResult {
                krate: krate.to_owned(),
                lines,
                branches,
                threshold,
                failures,
            }
        })
        .collect()
}

fn check_metric(
    krate: &str,
    metric: &str,
    actual: Option<f64>,
    threshold: f64,
    previous: Option<f64>,
    failures: &mut Vec<String>,
) {
    let Some(actual) = actual else { return };
    if actual < threshold {
        failures.push(format!(
            "{krate}: {metric} coverage {actual:.2}% < {threshold:.2}%"
        ));
    }
    if let Some(previous) = previous
        && previous - actual > MAX_DROP_PP
    {
        failures.push(format!(
            "{krate}: {metric} coverage dropped from {previous:.2}% to {actual:.2}% (max drop {MAX_DROP_PP} pp)"
        ));
    }
}

/// Renders a plain-text table of the results.
#[must_use]
pub fn render_table(results: &[CrateResult]) -> String {
    let fmt = |c: Counter| {
        c.percent()
            .map_or_else(|| "-".to_owned(), |p| format!("{p:.2}%"))
    };
    let width = results
        .iter()
        .map(|r| r.krate.len())
        .max()
        .unwrap_or(5)
        .max(5);
    let mut out = format!(
        "{:<width$}  {:>8}  {:>8}  {:>11}  status\n",
        "crate", "lines", "branches", "threshold"
    );
    for r in results {
        let status = if r.lines.count == 0 {
            "no code"
        } else if r.failures.is_empty() {
            "ok"
        } else {
            "FAIL"
        };
        let _ = writeln!(
            out,
            "{:<width$}  {:>8}  {:>8}  {:>5}/{:<5}  {status}",
            r.krate,
            fmt(r.lines),
            fmt(r.branches),
            r.threshold.line,
            r.threshold.branch,
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn report(files: &[(&str, u64, u64, u64, u64)]) -> Report {
        serde_json::from_value(json!({
            "data": [{
                "files": files.iter().map(|(f, lc, lv, bc, bv)| json!({
                    "filename": f,
                    "summary": {
                        "lines": {"count": lc, "covered": lv, "percent": 0.0},
                        "branches": {"count": bc, "covered": bv, "percent": 0.0},
                    }
                })).collect::<Vec<_>>()
            }]
        }))
        .unwrap()
    }

    fn crates() -> Vec<(String, PathBuf)> {
        vec![
            ("a".into(), "/ws/crates/a".into()),
            ("a-inner".into(), "/ws/crates/a/inner".into()),
            ("empty".into(), "/ws/crates/empty".into()),
        ]
    }

    fn thresholds() -> Thresholds {
        toml::from_str(
            "[default]\nline = 90.0\nbranch = 80.0\n[crates.a-inner]\nline = 95.0\nbranch = 90.0\n",
        )
        .unwrap()
    }

    // req: COV-2
    #[test]
    fn attributes_files_to_longest_prefix_and_passes() {
        let r = report(&[
            ("/ws/crates/a/src/lib.rs", 10, 9, 10, 8),
            ("/ws/crates/a/inner/src/lib.rs", 20, 20, 0, 0),
            ("/elsewhere/dep.rs", 5, 0, 0, 0),
        ]);
        let results = evaluate(&r, &crates(), &thresholds(), None);
        assert_eq!(results.len(), 3);
        let a = &results[0];
        assert_eq!(
            (a.krate.as_str(), a.lines, a.branches),
            (
                "a",
                Counter {
                    count: 10,
                    covered: 9
                },
                Counter {
                    count: 10,
                    covered: 8
                }
            )
        );
        assert_eq!(a.failures, Vec::<String>::new());
        assert_eq!(
            results[1].lines,
            Counter {
                count: 20,
                covered: 20
            }
        );
        assert_eq!(results[2].lines.percent(), None);
        assert!(results.iter().all(|r| r.failures.is_empty()));
    }

    // req: COV-3
    #[test]
    fn per_crate_thresholds_apply() {
        let r = report(&[("/ws/crates/a/inner/src/lib.rs", 100, 94, 10, 8)]);
        let results = evaluate(&r, &crates(), &thresholds(), None);
        assert_eq!(
            results[1].failures,
            vec![
                "a-inner: line coverage 94.00% < 95.00%",
                "a-inner: branch coverage 80.00% < 90.00%"
            ]
        );
    }

    // req: COV-5
    #[test]
    fn drop_against_baseline_fails() {
        let r = report(&[("/ws/crates/a/src/lib.rs", 1000, 950, 0, 0)]);
        let baseline = Baseline {
            crates: BTreeMap::from([(
                "a".into(),
                BaselineEntry {
                    line: Some(95.2),
                    branch: None,
                },
            )]),
        };
        let results = evaluate(&r, &crates(), &thresholds(), Some(&baseline));
        assert_eq!(
            results[0].failures,
            vec!["a: line coverage dropped from 95.20% to 95.00% (max drop 0.1 pp)"]
        );
        let ok = Baseline {
            crates: BTreeMap::from([(
                "a".into(),
                BaselineEntry {
                    line: Some(95.05),
                    branch: None,
                },
            )]),
        };
        let failures = &evaluate(&r, &crates(), &thresholds(), Some(&ok))[0].failures;
        assert_eq!(failures, &Vec::<String>::new());
    }

    #[test]
    fn baseline_roundtrip_and_table() {
        let r = report(&[("/ws/crates/a/src/lib.rs", 3, 2, 0, 0)]);
        let results = evaluate(&r, &crates(), &thresholds(), None);
        let baseline = Baseline::from_results(&results);
        assert_eq!(
            baseline.crates["a"],
            BaselineEntry {
                line: Some(66.67),
                branch: None
            }
        );

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("baseline.json");
        assert_eq!(Baseline::load_optional(&path).unwrap(), None);
        baseline.save(&path).unwrap();
        assert_eq!(Baseline::load_optional(&path).unwrap(), Some(baseline));
        std::fs::write(&path, "nope").unwrap();
        assert!(Baseline::load_optional(&path).is_err());
        assert!(Baseline::load_optional(dir.path()).is_err());
        assert!(
            Baseline::default()
                .save(&dir.path().join("missing/dir.json"))
                .is_err()
        );

        let table = render_table(&results);
        assert!(table.starts_with("crate  "));
        assert!(table.contains("66.67%"));
        assert!(table.contains("FAIL"));
        assert!(table.contains("no code"));
        assert!(
            table
                .lines()
                .any(|l| l.starts_with("a-inner") && l.ends_with("no code"))
        );
    }

    #[test]
    fn table_marks_passing_crates_ok() {
        let r = report(&[("/ws/crates/a/src/lib.rs", 10, 10, 0, 0)]);
        let table = render_table(&evaluate(&r, &crates(), &thresholds(), None));
        assert!(
            table
                .lines()
                .any(|l| l.starts_with("a ") && l.ends_with("ok"))
        );
        assert_eq!(render_table(&[]).lines().count(), 1);
    }

    #[test]
    fn loading_errors() {
        let dir = tempfile::tempdir().unwrap();
        assert!(Report::load(&dir.path().join("missing")).is_err());
        assert!(Thresholds::load(&dir.path().join("missing")).is_err());
        std::fs::write(dir.path().join("bad"), "{").unwrap();
        assert!(Report::load(&dir.path().join("bad")).is_err());
        assert!(Thresholds::load(&dir.path().join("bad")).is_err());
    }
}
