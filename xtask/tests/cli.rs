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

/// Regression: held stdio locks once blocked the connection thread's log line, so a failed
/// connection never closed the client and `--max-connections` never returned.
#[test]
fn wire_capture_failed_upstream_closes_client_and_exits() {
    use std::io::Read;
    use std::net::{TcpListener, TcpStream};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let free = TcpListener::bind("127.0.0.1:0").unwrap();
    let listen = free.local_addr().unwrap().to_string();
    drop(free);
    let out = tempfile::tempdir().unwrap();
    let mut child = Command::new(assert_cmd::cargo::cargo_bin("xtask"))
        .args(["wire-capture", &listen, "127.0.0.1:1"])
        .arg(out.path().join("rec"))
        .args(["--max-connections", "1"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut client = loop {
        match TcpStream::connect(&listen) {
            Ok(c) => break c,
            Err(e) => assert!(Instant::now() < deadline, "proxy never listened: {e}"),
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let eof = client.read(&mut [0u8; 1]);
    let exited = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() > deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert!(matches!(eof, Ok(0)), "client did not see EOF: {eof:?}");
    assert!(
        exited.is_some_and(|s| s.success()),
        "proxy did not exit: {stderr}"
    );
    assert!(stderr.contains("connection 000"), "{stderr}");
}
