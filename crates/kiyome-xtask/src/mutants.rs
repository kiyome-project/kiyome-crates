//! Mutation score gate (spec 08 §3, COV-8).
//!
//! Reads `mutants.out/outcomes.json` written by cargo-mutants. The score is the
//! share of viable mutants that tests detected: `(caught + timeout) /
//! (caught + missed + timeout)`. Unviable mutants (that do not compile) are
//! excluded.

use std::path::Path;

use anyhow::{Context, Result};
use serde::Deserialize;

/// The subset of cargo-mutants' `outcomes.json` used here.
#[derive(Debug, Deserialize)]
pub struct Outcomes {
    /// Mutants detected by a failing test.
    #[serde(default)]
    pub caught: u64,
    /// Mutants no test detected.
    #[serde(default)]
    pub missed: u64,
    /// Mutants that made the tests hang (counted as detected).
    #[serde(default)]
    pub timeout: u64,
    /// Individual results.
    #[serde(default)]
    pub outcomes: Vec<Outcome>,
}

/// One scenario result.
#[derive(Debug, Deserialize)]
pub struct Outcome {
    /// `"Baseline"` or `{"Mutant": {...}}`.
    pub scenario: serde_json::Value,
    /// For example `"CaughtMutant"` or `"MissedMutant"`.
    pub summary: String,
}

impl Outcomes {
    /// Loads `outcomes.json`.
    ///
    /// # Errors
    /// Fails if the file cannot be read or parsed.
    pub fn load(path: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))
    }

    /// Mutation score in percent, or `None` if there were no viable mutants.
    #[must_use]
    #[allow(clippy::cast_precision_loss)] // counts are far below 2^52
    pub fn score(&self) -> Option<f64> {
        let viable = self.caught + self.missed + self.timeout;
        (viable > 0).then(|| (self.caught + self.timeout) as f64 * 100.0 / viable as f64)
    }

    /// Names of missed mutants.
    #[must_use]
    pub fn missed_names(&self) -> Vec<String> {
        self.outcomes
            .iter()
            .filter(|o| o.summary == "MissedMutant")
            .map(|o| {
                o.scenario
                    .pointer("/Mutant/name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("<unnamed mutant>")
                    .to_owned()
            })
            .collect()
    }
}

/// Checks the score against `min` (percent). Returns a summary line and violations.
#[must_use]
pub fn check(outcomes: &Outcomes, min: f64) -> (String, Vec<String>) {
    match outcomes.score() {
        None => ("mutation-score: no viable mutants".to_owned(), Vec::new()),
        Some(score) => {
            let summary = format!(
                "mutation-score: {score:.2}% ({} caught, {} timeout, {} missed; minimum {min:.2}%)",
                outcomes.caught, outcomes.timeout, outcomes.missed
            );
            if score >= min {
                (summary, Vec::new())
            } else {
                let mut violations = vec![format!("score {score:.2}% is below {min:.2}%")];
                violations.extend(
                    outcomes
                        .missed_names()
                        .into_iter()
                        .map(|n| format!("missed: {n}")),
                );
                (summary, violations)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn outcomes(caught: u64, missed: u64, timeout: u64) -> Outcomes {
        serde_json::from_value(json!({
            "caught": caught, "missed": missed, "timeout": timeout, "unviable": 3,
            "outcomes": [
                {"scenario": "Baseline", "summary": "Success"},
                {"scenario": {"Mutant": {"name": "src/a.rs:1:1: replace f -> u8 with 0"}}, "summary": "MissedMutant"},
                {"scenario": {"Mutant": {}}, "summary": "MissedMutant"},
                {"scenario": {"Mutant": {"name": "src/a.rs:2:1"}}, "summary": "CaughtMutant"},
            ]
        }))
        .unwrap()
    }

    // req: COV-8
    #[test]
    fn score_counts_timeouts_as_detected() {
        assert_eq!(outcomes(8, 1, 1).score(), Some(90.0));
        assert_eq!(outcomes(0, 0, 0).score(), None);
    }

    #[test]
    fn check_passes_and_fails() {
        let (summary, v) = check(&outcomes(17, 3, 0), 85.0);
        assert_eq!(
            summary,
            "mutation-score: 85.00% (17 caught, 0 timeout, 3 missed; minimum 85.00%)"
        );
        assert_eq!(v, Vec::<String>::new());

        let (_, v) = check(&outcomes(16, 4, 0), 85.0);
        assert_eq!(
            v,
            vec![
                "score 80.00% is below 85.00%",
                "missed: src/a.rs:1:1: replace f -> u8 with 0",
                "missed: <unnamed mutant>",
            ]
        );

        let (summary, v) = check(&outcomes(0, 0, 0), 85.0);
        assert_eq!(summary, "mutation-score: no viable mutants");
        assert_eq!(v, Vec::<String>::new());
    }

    #[test]
    fn load_reads_cargo_mutants_output() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("outcomes.json");
        std::fs::write(
            &path,
            r#"{"total_mutants": 1, "caught": 1, "missed": 0, "timeout": 0, "outcomes": []}"#,
        )
        .unwrap();
        assert_eq!(Outcomes::load(&path).unwrap().score(), Some(100.0));
        assert!(Outcomes::load(&dir.path().join("missing")).is_err());
        std::fs::write(&path, "[").unwrap();
        assert!(Outcomes::load(&path).is_err());
    }
}
