//! Runs the xtask binary end to end against this workspace.

#![allow(clippy::unwrap_used)] // test-only crate

use assert_cmd::Command;
use predicates::prelude::*;

fn xtask() -> Command {
    Command::cargo_bin("xtask").unwrap()
}

#[test]
fn layers_pass_on_workspace() {
    xtask()
        .arg("layers")
        .assert()
        .success()
        .stdout(predicate::str::contains("layers: ok"));
}

#[test]
fn exemptions_register_is_current() {
    xtask().args(["exemptions", "--check"]).assert().success();
}

#[test]
fn trace_titles_the_report_with_the_product() {
    let out = tempfile::tempdir().unwrap();
    xtask()
        .args(["trace", "--out"])
        .arg(out.path())
        .assert()
        .success();
    let html = std::fs::read_to_string(out.path().join("trace.html")).unwrap();
    assert!(html.contains("kiyome-crates traceability"));
}

#[test]
fn unknown_command_is_usage_error() {
    xtask().arg("nope").assert().code(2);
}

// req: CR-4
#[test]
fn similarity_scans_every_corpus_that_is_set() {
    let corpus = tempfile::tempdir().unwrap();
    std::fs::write(corpus.path().join("other.go"), "package other").unwrap();
    let clean = |var: &str| {
        xtask()
            .arg("similarity")
            .env_remove("NOMAD_CORPUS_DIR")
            .env_remove("CONSUL_CORPUS_DIR")
            .env(var, corpus.path())
            .assert()
    };
    clean("NOMAD_CORPUS_DIR").success();
    clean("CONSUL_CORPUS_DIR")
        .success()
        .stdout(predicate::str::contains("similarity: ok"));

    // A corpus holding a copy of one of our own files is reported.
    let own = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/main.rs")).unwrap();
    std::fs::write(corpus.path().join("copied.rs"), own.repeat(10)).unwrap();
    clean("CONSUL_CORPUS_DIR")
        .code(1)
        .stdout(predicate::str::contains("copied.rs"));

    xtask()
        .arg("similarity")
        .env_remove("NOMAD_CORPUS_DIR")
        .env_remove("CONSUL_CORPUS_DIR")
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "NOMAD_CORPUS_DIR, CONSUL_CORPUS_DIR",
        ));
}
