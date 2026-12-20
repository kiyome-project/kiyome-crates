//! `[fixtures]` in xtask.toml: the header that carries the index a wait compares.

#![allow(clippy::unwrap_used)] // test-only crate

mod common;

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;

use common::{contains, xtask};

/// Answers every request with an index of 9 in the body and two different index headers.
fn serve(listener: &TcpListener) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else { return };
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            while reader.read_line(&mut line).unwrap_or(0) > 2 && !line.ends_with("\r\n\r\n") {}
            let body = r#"{"Index":9}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Consul-Index: 3\r\nX-Nomad-Index: 99\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            writer.write_all(response.as_bytes()).unwrap();
        }
    }
}

const SCENARIO: &str = r#"
name = "waits"
[[step]]
name = "read"
path = "/v1/index"
wait = { pointer = "/Index", equals = 9, index_above = "/Index", attempts = 1, interval_ms = 1 }
"#;

fn record(index_header: &str, target: &str) -> common::Assert {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("xtask.toml"),
        format!(
            "product = \"p\"\n[similarity]\ncorpus_envs = []\nsources = []\n[fixtures]\nindex_header = \"{index_header}\"\n"
        ),
    )
    .unwrap();
    std::fs::write(dir.path().join("s.toml"), SCENARIO).unwrap();
    xtask()
        .arg("--root")
        .arg(dir.path())
        .args(["fixtures", "record", "--target", target, "s.toml"])
        .assert()
}

// req: CR-2
#[test]
fn index_header_comes_from_config() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || serve(&listener));

    // The consul index (3) is below the body's index (9): the wait never succeeds.
    record("x-consul-index", &target)
        .code(1)
        .stderr(contains(", index 3)"));
    // The nomad index (99) is above it.
    record("x-nomad-index", &target)
        .success()
        .stdout(contains("recorded waits (1 steps)"));
}

// req: CR-2
#[test]
fn fixture_helpers_are_public_for_product_subcommands() {
    use kiyome_xtask::fixtures::{
        Normalize, Scenario, Step, UUID, compile, decode_body, normalize, record,
    };
    let _ = (record, decode_body, normalize);
    assert!(UUID.is_match("0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0"));
    assert!(compile("^a$").is_match("a"));
    let rules = Normalize::default();
    let mut value = serde_json::json!({"a": 1});
    normalize(&mut value, &rules);
    let _: Option<(Scenario, Step)> = None;
}

// req: CR-2
#[test]
fn scenario_names_cannot_leave_the_fixture_dir() {
    use kiyome_xtask::fixtures::Scenario;
    let dir = tempfile::tempdir().unwrap();
    let load = |name: &str| {
        let path = dir.path().join("s.toml");
        std::fs::write(
            &path,
            format!("name = \"{name}\"\n[[step]]\nname = \"a\"\npath = \"/\"\n"),
        )
        .unwrap();
        Scenario::load(&path)
    };
    for bad in ["../x", "a/b", "..", ".", ""] {
        let err = format!("{:#}", load(bad).unwrap_err());
        assert!(
            err.contains("scenario") && err.contains(bad),
            "{bad}: {err}"
        );
    }
    assert_eq!(load("ok-name.v2").unwrap().name, "ok-name.v2");
}

// req: CR-2
#[test]
fn body_files_stay_inside_the_root() {
    use kiyome_xtask::fixtures::{Scenario, request_body};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("in.bin"), b"inside").unwrap();
    std::fs::write(dir.path().join("outside"), b"secret").unwrap();
    std::os::unix::fs::symlink(dir.path().join("outside"), root.join("link")).unwrap();
    let body = |file: &str| {
        let text =
            format!("name = \"s\"\n[[step]]\nname = \"a\"\npath = \"/\"\nbody_file = \"{file}\"\n");
        let scenario: Scenario = toml::from_str(&text).unwrap();
        request_body(
            &scenario.steps[0],
            &root,
            &std::collections::BTreeMap::new(),
        )
    };
    assert_eq!(body("in.bin").unwrap().unwrap(), b"inside");
    // A directory is inside the root but cannot be read as a body.
    assert!(format!("{:#}", body(".").unwrap_err()).contains("reading"));
    for bad in ["/etc/hostname", "../outside", "link"] {
        let err = format!("{:#}", body(bad).unwrap_err());
        assert!(err.contains(bad), "{bad}: {err}");
    }
}
