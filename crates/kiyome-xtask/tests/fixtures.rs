//! End-to-end test of fixture recording over real HTTP against an in-process server.

#![allow(clippy::unwrap_used, clippy::expect_used)] // test-only crate

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};

mod common;

use common::{contains, xtask};

/// Requests seen on `/v1/counter`, which reports the count so a waiting step has to retry.
static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Serves canned JSON by path, with HTTP/1.1 keep-alive, until the client disconnects.
fn serve(listener: &TcpListener) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else { return };
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        loop {
            let mut request_line = String::new();
            if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
                break;
            }
            let path = request_line
                .split_whitespace()
                .nth(1)
                .unwrap_or("/")
                .to_owned();
            let mut length = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            let (status, reply) = match path.as_str() {
                "/v1/things" => (
                    "200 OK",
                    r#"{"ID":"0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0","Index":5}"#.to_owned(),
                ),
                p if p.starts_with("/v1/thing/") => (
                    "200 OK",
                    format!(
                        r#"{{"Path":"{p}","Echo":{}}}"#,
                        String::from_utf8(body).unwrap_or_default().len()
                    ),
                ),
                "/v1/counter" => (
                    "200 OK",
                    format!(r#"{{"N":{}}}"#, COUNTER.fetch_add(1, Ordering::SeqCst) + 1),
                ),
                _ => ("404 Not Found", "not found".to_owned()),
            };
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nX-Index: 5\r\nContent-Length: {}\r\n\r\n{reply}",
                reply.len()
            );
            writer.write_all(response.as_bytes()).unwrap();
        }
    }
}

const CONFIG: &str = "product = \"p\"\n[similarity]\ncorpus_envs = []\nsources = []\n[fixtures]\nindex_header = \"x-nomad-index\"\n";

const SCENARIO: &str = r#"
name = "things"
description = "create and read a thing"
[normalize]
index_keys = ["Index", "x-index"]
headers = ["content-type", "x-index"]

[[step]]
name = "create"
method = "PUT"
path = "/v1/things"
body = '{"Name": "a"}'
expect_status = 200
capture = { id = "/ID" }

[[step]]
name = "read"
path = "/v1/thing/${id}"
headers = { "X-Thing" = "${id}" }
body = '{"Ref": "${id}"}'
expect_status = 200

[[step]]
name = "missing"
path = "/nope"

[[step]]
name = "counted"
path = "/v1/counter"
wait = { pointer = "/N", equals = 3, interval_ms = 1 }
"#;

// req: CR-2
#[test]
fn records_over_http_and_diffs_recordings() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || serve(&listener));

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("xtask.toml"), CONFIG).unwrap();
    std::fs::write(dir.path().join("things.toml"), SCENARIO).unwrap();
    xtask()
        .args(["--root"])
        .arg(dir.path())
        .args([
            "fixtures",
            "record",
            "--target",
            &format!("http://{addr}"),
            "--out",
            "rec",
            "things.toml",
        ])
        .assert()
        .success()
        .stdout(contains("recorded things (4 steps)"));

    let recording: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.path().join("rec/things.json")).unwrap())
            .unwrap();
    assert_eq!(recording["steps"][0]["response"]["body"]["ID"], "<uuid:1>");
    assert_eq!(
        recording["steps"][0]["response"]["body"]["Index"],
        "<index:1>"
    );
    assert_eq!(
        recording["steps"][0]["response"]["headers"]["x-index"],
        "<index:1>"
    );
    assert_eq!(
        recording["steps"][1]["request"]["path"],
        "/v1/thing/<uuid:1>"
    );
    assert_eq!(
        recording["steps"][1]["response"]["body"]["Path"],
        "/v1/thing/<uuid:1>"
    );
    assert_eq!(recording["steps"][2]["response"]["status"], 404);
    assert_eq!(recording["steps"][3]["response"]["body"]["N"], 3);
    assert_eq!(
        recording["steps"][2]["response"]["body"]["text"],
        "not found"
    );

    // Identical recordings pass; a change is reported by JSON pointer.
    xtask()
        .arg("--root")
        .arg(dir.path())
        .args(["fixtures", "diff", "rec/things.json", "rec/things.json"])
        .assert()
        .success();
    let mut changed = recording.clone();
    changed["steps"][2]["response"]["status"] = 200.into();
    std::fs::write(dir.path().join("rec/changed.json"), changed.to_string()).unwrap();
    xtask()
        .arg("--root")
        .arg(dir.path())
        .args(["fixtures", "diff", "rec/things.json", "rec/changed.json"])
        .assert()
        .code(1)
        .stdout(contains("/steps/2/response/status: expected 404, got 200"));
}

// req: CR-2 (diff with a scenario normalises both sides with its rules)
#[test]
fn diff_with_a_scenario_normalizes_both_sides() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("s.toml"),
        "name = \"s\"\n[normalize]\nvolatile_keys = [\"Hash\"]\n[[step]]\nname = \"a\"\npath = \"/\"\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("old.json"), r#"{"Hash": "raw"}"#).unwrap();
    std::fs::write(dir.path().join("new.json"), r#"{"Hash": "<volatile>"}"#).unwrap();
    let run = |extra: &[&str]| {
        xtask()
            .arg("--root")
            .arg(dir.path())
            .args(["fixtures", "diff"])
            .args(extra)
            .args(["old.json", "new.json"])
            .assert()
    };
    run(&["--scenario", "s.toml"]).success();
    run(&[]).code(1);
}

#[test]
fn unreachable_targets_fail_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("xtask.toml"), CONFIG).unwrap();
    std::fs::write(
        dir.path().join("s.toml"),
        "name = \"s\"\n[[step]]\nname = \"a\"\npath = \"/\"\n",
    )
    .unwrap();
    xtask()
        .arg("--root")
        .arg(dir.path())
        .args([
            "fixtures",
            "record",
            "--target",
            "http://127.0.0.1:1",
            "s.toml",
        ])
        .assert()
        .code(1)
        .stderr(contains("GET http://127.0.0.1:1/"));
}
