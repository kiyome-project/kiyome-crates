//! Runs the gates end to end through `run` against synthetic workspaces.

#![allow(clippy::unwrap_used)] // test-only crate

use std::ffi::OsString;
use std::path::Path;

use kiyome_xtask::run;

struct Outcome {
    code: u8,
    out: String,
}

impl Outcome {
    fn success(&self) -> &Self {
        assert_eq!(self.code, 0, "{}", self.out);
        self
    }
    fn code(&self, code: u8) -> &Self {
        assert_eq!(self.code, code, "{}", self.out);
        self
    }
    fn stdout_contains(&self, text: &str) -> &Self {
        assert!(self.out.contains(text), "{text:?} not in {:?}", self.out);
        self
    }
}

fn xtask(args: &[&str], root: Option<&Path>) -> Outcome {
    let mut all: Vec<OsString> = vec!["xtask".into()];
    if let Some(root) = root {
        all.extend(["--root".into(), root.into()]);
    }
    all.extend(args.iter().map(OsString::from));
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run(all, &mut out, &mut err);
    out.extend(err);
    Outcome {
        code,
        out: String::from_utf8(out).unwrap(),
    }
}

#[test]
fn unknown_command_is_usage_error() {
    xtask(&["nope"], None).code(2);
}

/// A minimal workspace: one crate at `crates/a`, metadata, thresholds and an llvm-cov report.
fn coverage_workspace(covered_lines: u64) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let crate_dir = root.join("crates/a");
    std::fs::create_dir_all(&crate_dir).unwrap();
    let metadata = serde_json::json!({
        "packages": [{"name": "a", "id": "a-id", "manifest_path": crate_dir.join("Cargo.toml"), "dependencies": []}],
        "workspace_members": ["a-id"],
    });
    std::fs::write(root.join("metadata.json"), metadata.to_string()).unwrap();
    std::fs::write(
        root.join("coverage.toml"),
        "[default]\nline = 90.0\nbranch = 80.0\n",
    )
    .unwrap();
    let report = serde_json::json!({"data": [{"files": [{
        "filename": crate_dir.join("src/lib.rs"),
        "summary": {"lines": {"count": 100, "covered": covered_lines}, "branches": {"count": 0, "covered": 0}},
    }]}]});
    std::fs::write(root.join("report.json"), report.to_string()).unwrap();
    dir
}

fn coverage_gate(dir: &tempfile::TempDir, extra: &[&str]) -> Outcome {
    let mut args = vec![
        "coverage-gate",
        "--report",
        "report.json",
        "--metadata",
        "metadata.json",
    ];
    args.extend(extra);
    xtask(&args, Some(dir.path()))
}

// req: COV-2, COV-5
#[test]
fn coverage_gate_cli_enforces_thresholds_and_baseline() {
    let dir = coverage_workspace(95);
    coverage_gate(&dir, &["--update-baseline"])
        .success()
        .stdout_contains("baseline written to");
    assert!(dir.path().join("coverage-baseline.json").exists());
    coverage_gate(&dir, &[])
        .success()
        .stdout_contains("coverage-gate: ok");

    // 92 % passes the threshold but drops 3 pp below the recorded baseline.
    let lower = coverage_workspace(92);
    std::fs::copy(
        dir.path().join("coverage-baseline.json"),
        lower.path().join("coverage-baseline.json"),
    )
    .unwrap();
    coverage_gate(&lower, &[])
        .code(1)
        .stdout_contains("dropped from 95.00% to 92.00%");

    let failing = coverage_workspace(50);
    coverage_gate(&failing, &[])
        .code(1)
        .stdout_contains("line coverage 50.00% < 90.00%");
}

#[test]
fn exemptions_cli_writes_the_register() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("docs")).unwrap();
    xtask(&["exemptions"], Some(dir.path()))
        .success()
        .stdout_contains("wrote 0 entries");
    assert!(
        std::fs::read_to_string(dir.path().join("docs/coverage-exemptions.md"))
            .unwrap()
            .contains("No exemptions.")
    );
    xtask(&["exemptions", "--check"], Some(dir.path())).success();
}

#[test]
fn layers_and_vendor_report_a_bad_root() {
    let dir = tempfile::tempdir().unwrap();
    xtask(&["layers", "--metadata", "missing.json"], Some(dir.path())).code(1);
    xtask(&["ui-vendor"], Some(dir.path())).code(1);
    xtask(&["exemptions", "--check"], Some(dir.path())).code(1);
}

#[test]
fn mutation_score_gate() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("outcomes.json");
    std::fs::write(
        &path,
        r#"{"caught": 1, "missed": 1, "timeout": 0, "outcomes": []}"#,
    )
    .unwrap();
    let path = path.to_str().unwrap();
    xtask(&["mutation-score", "--min", "50", "--outcomes", path], None)
        .success()
        .stdout_contains("mutation-score: 50.00%");
    xtask(&["mutation-score", "--outcomes", path], None)
        .code(1)
        .stdout_contains("score 50.00% is below 85.00%");
}

// req: DEV-006
#[test]
fn wire_capture_subcommand_is_wired() {
    let dir = tempfile::tempdir().unwrap();
    let args = [
        "wire-capture",
        "127.0.0.1:0",
        "127.0.0.1:1",
        "cap",
        "--max-connections",
        "0",
    ];
    xtask(&args, Some(dir.path()))
        .success()
        .stdout_contains("wire-capture: 127.0.0.1:0");
    assert!(dir.path().join("cap").is_dir());
    xtask(
        &["wire-capture", "not-an-address", "127.0.0.1:1", "cap2"],
        Some(dir.path()),
    )
    .code(1);
}
