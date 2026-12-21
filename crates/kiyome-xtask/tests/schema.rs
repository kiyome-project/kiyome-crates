//! `cargo xtask schema-check` against a small repository tree.

#![allow(clippy::unwrap_used, clippy::expect_used)] // test-only crate

mod common;

use common::{contains, xtask};

fn frame(kind: u8, flags: u16, id: u32, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![0, kind];
    f.extend(flags.to_be_bytes());
    f.extend(id.to_be_bytes());
    f.extend(u32::try_from(payload.len()).unwrap().to_be_bytes());
    f.extend(payload);
    f
}

fn msgpack(entries: &[(&str, kiyome_codec::Value)]) -> Vec<u8> {
    let map = kiyome_codec::Value::Map(
        entries
            .iter()
            .map(|(k, v)| (kiyome_codec::Value::str(k), v.clone()))
            .collect(),
    );
    kiyome_codec::to_vec(&map).unwrap()
}

/// A recorded version with one RPC call and a snapshot with two records.
fn wire_corpus(root: &std::path::Path) {
    use kiyome_codec::Value;
    let version = root.join("fixtures/wire/rpc/v1");
    std::fs::create_dir_all(version.join("conns")).unwrap();
    let mut request = vec![1u8];
    request.extend(msgpack(&[
        ("Seq", Value::Uint(1)),
        ("ServiceMethod", Value::str("Thing.Get")),
    ]));
    request.extend(msgpack(&[("ID", Value::str("a"))]));
    let mut c2s = vec![6u8];
    c2s.extend(frame(0, 1, 1, &request));
    std::fs::write(version.join("conns/000.c2s"), c2s).unwrap();
    std::fs::write(version.join("conns/000.s2c"), []).unwrap();
    let mut state = msgpack(&[]);
    for (kind, record) in [(1u8, msgpack(&[("ID", Value::Int(5))])), (9, msgpack(&[]))] {
        state.push(kind);
        state.extend(record);
    }
    let mut tar = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(state.len() as u64);
    header.set_cksum();
    tar.append_data(&mut header, "state.bin", state.as_slice())
        .unwrap();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    std::io::Write::write_all(&mut gz, &tar.into_inner().unwrap()).unwrap();
    std::fs::write(version.join("snapshot.snap"), gz.finish().unwrap()).unwrap();
}

const CONFIG: &str = r#"product = "p"
[similarity]
corpus_envs = []
sources = []
[schema]
base = "docs/protocol/schema/nomad-1.6.5.toml"
overlay = "docs/protocol/schema/nomad-2.0.7.toml"
output = "crates/ronin-structs/src/generated.rs"
title = "Nomad wire types"
wire_corpus = "fixtures/wire/rpc"
"#;

fn tree(recording: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("xtask.toml"), CONFIG).unwrap();
    let schema = dir.path().join("docs/protocol/schema");
    std::fs::create_dir_all(&schema).unwrap();
    std::fs::create_dir_all(dir.path().join("fixtures/wire/rpc")).unwrap();
    std::fs::create_dir_all(dir.path().join("fixtures/api/recorded")).unwrap();
    std::fs::write(
        schema.join("nomad-1.6.5.toml"),
        "[types.Thing]\n[[types.Thing.fields]]\nname = \"ID\"\nwire = \"ID\"\ntype = \"string\"\n",
    )
    .unwrap();
    std::fs::write(schema.join("nomad-2.0.7.toml"), "").unwrap();
    std::fs::write(
        schema.join("samples.toml"),
        "[json]\n\"things/read\" = \"Thing\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("fixtures/api/recorded/things.json"),
        recording,
    )
    .unwrap();
    dir
}

fn schema_check(dir: &tempfile::TempDir) -> common::Assert {
    xtask()
        .arg("--root")
        .arg(dir.path())
        .arg("schema-check")
        .assert()
}

const STEP: &str = r#"{"name":"read","response":{"status":200,"body":BODY}}"#;

fn recording(steps: &[String]) -> String {
    format!(r#"{{"scenario":"things","steps":[{}]}}"#, steps.join(","))
}

// req: WIRE-007
#[test]
fn clean_tree_passes_and_findings_fail() {
    let ok = tree(&recording(&[STEP.replace("BODY", r#"{"ID":"a"}"#)]));
    schema_check(&ok)
        .success()
        .stdout(contains("schema-check: ok"));

    let error_step =
        r#"{"name":"missing","response":{"status":404,"body":"not found"}}"#.to_owned();
    let bad = tree(&recording(&[
        STEP.replace("BODY", r#"{"ID":"a","New":1}"#),
        error_step,
        r#"{"name":"other","response":{"status":200,"body":{}}}"#.to_owned(),
    ]));
    schema_check(&bad)
        .failure()
        .stdout(contains("unknown-key Thing.New ×1: things/read: int 1"))
        .stdout(contains("unmapped sample things/other"))
        .stderr(contains("schema-check: 2 finding(s)"));
}

#[test]
fn wire_samples_are_checked_too() {
    let dir = tree(&recording(&[STEP.replace("BODY", r#"{"ID":"a"}"#)]));
    wire_corpus(dir.path());
    let schema = dir.path().join("docs/protocol/schema");
    std::fs::write(
        schema.join("samples.toml"),
        "[rpc]\n\"Thing.Get request\" = \"Thing\"\n[snapshot]\n\"1\" = \"Thing\"\n[json]\n\"things/read\" = \"Thing\"\n",
    )
    .unwrap();
    std::fs::write(
        schema.join("nomad-2.0.7.toml"),
        "[types.Thing]\nadd = [{ name = \"X\", wire = \"X\", type = \"pkg.External\", omitempty = true, evidence = \"e\" }]\n",
    )
    .unwrap();
    // Snapshot record 1 has ID as an int (a kind finding); record 9 is unmapped.
    schema_check(&dir)
        .failure()
        .stdout(contains(
            "kind string.snapshot 1.ID ×1: expected string, got int",
        ))
        .stdout(contains("unmapped sample snapshot 9"));
    std::fs::write(
        schema.join("samples.toml"),
        "[rpc]\n\"Thing.Get request\" = \"Thing\"\n[snapshot]\n\"1\" = \"-\"\n\"9\" = \"-\"\n[json]\n\"things/read\" = \"Thing\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("fixtures/api/recorded/things.json"),
        recording(&[STEP.replace("BODY", r#"{"ID":"a","X":1}"#)]),
    )
    .unwrap();
    schema_check(&dir)
        .success()
        .stdout(contains("external types (not checked): {\"pkg.External\"}"))
        .stdout(contains("schema-check: ok"));
}

// req: WIRE-007
#[test]
fn error_replies_are_skipped_not_unmapped() {
    use kiyome_codec::Value;
    let dir = tree(&recording(&[STEP.replace("BODY", r#"{"ID":"a"}"#)]));
    wire_corpus(dir.path());
    let mut s2c = msgpack(&[
        ("ServiceMethod", Value::str("Thing.Get")),
        ("Error", Value::str("boom")),
    ]);
    s2c.extend(msgpack(&[]));
    std::fs::write(
        dir.path().join("fixtures/wire/rpc/v1/conns/000.s2c"),
        frame(0, 2, 1, &s2c),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("docs/protocol/schema/samples.toml"),
        "[rpc]\n\"Thing.Get request\" = \"Thing\"\n[snapshot]\n\"1\" = \"-\"\n\"9\" = \"-\"\n[json]\n\"things/read\" = \"Thing\"\n",
    )
    .unwrap();
    schema_check(&dir)
        .success()
        .stdout(contains("schema-check: ok"));
}

const BASE: &str = r#"
[types.Job]
file = "structs.go"
[[types.Job.fields]]
name = "ID"
wire = "ID"
type = "string"
[[types.Job.fields]]
name = "Tasks"
wire = "Tasks"
type = "[]*Task"
omitempty = true
[[types.Job.fields]]
name = "Meta"
wire = "Meta"
type = "map[string]*Task"
[[types.Job.fields]]
name = "Type"
wire = "Type"
type = "*Task"
[[types.Job.fields]]
name = "Submitted"
wire = "Submitted"
type = "time.Time"
[[types.Job.fields]]
name = "Addr"
wire = "Addr"
type = "net.IP"
[[types.Job.fields]]
name = "Raw"
wire = "Raw"
type = "[]byte"
[[types.Job.fields]]
name = "Any"
wire = "Any"
type = "ext.Thing"
[[types.Job.fields]]
name = "Count"
wire = "Count"
type = "*int"

[types.Task]
[[types.Task.fields]]
name = "Name"
wire = "Name"
type = "string"

[types.Empty]
fields = []

[types.Names]
underlying = "[]string"
"#;

fn gen_tree(base: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("xtask.toml"), CONFIG).unwrap();
    let schema = dir.path().join("docs/protocol/schema");
    std::fs::create_dir_all(&schema).unwrap();
    std::fs::create_dir_all(dir.path().join("crates/ronin-structs/src")).unwrap();
    std::fs::write(schema.join("nomad-1.6.5.toml"), base).unwrap();
    std::fs::write(
        schema.join("nomad-2.0.7.toml"),
        "[types.Job]\nadd = [{ name = \"Drain\", wire = \"Drain\", type = \"bool\", only = \"json\", evidence = \"x\" }, { name = \"Bus\", wire = \"Bus\", type = \"int\", only = \"msgpack\", evidence = \"x\" }]\n",
    )
    .unwrap();
    dir
}

fn structs_gen(dir: &tempfile::TempDir, check: bool) -> common::Assert {
    let mut cmd = xtask();
    cmd.arg("--root").arg(dir.path()).arg("structs-gen");
    if check {
        cmd.arg("--check");
    }
    cmd.assert()
}

#[test]
fn structs_gen_writes_and_checks() {
    let dir = gen_tree(BASE);
    structs_gen(&dir, true)
        .failure()
        .stderr(contains("is stale"));
    structs_gen(&dir, false).success().stdout(contains(
        "wrote crates/ronin-structs/src/generated.rs (4 types)",
    ));
    structs_gen(&dir, true)
        .success()
        .stdout(contains("up to date (4 types)"));
    let code =
        std::fs::read_to_string(dir.path().join("crates/ronin-structs/src/generated.rs")).unwrap();
    for expected in [
        "pub struct Job {",
        "pub tasks: Option<Vec<Task>>,",
        "pub meta: Option<IndexMap<String, Option<Task>>>,",
        "pub r#type: Option<Box<Task>>,",
        "pub submitted: GoTime,",
        "pub addr: Option<IpBytes>,",
        "pub raw: Option<Bytes>,",
        "pub any: Opaque,",
        "pub count: Option<i64>,",
        "let json = s.is_human_readable();",
        "if json {",
        "if !json {",
        "if !self.tasks.is_go_zero() {",
        "pub type Names = Option<Vec<String>>;",
        "fn is_go_zero(&self) -> bool {\n        true\n    }",
        "\"Job\" => go::<Job>(bytes),",
    ] {
        assert!(code.contains(expected), "missing {expected:?} in:\n{code}");
    }
}

#[test]
fn structs_gen_rejects_clashes_and_unmappable_types() {
    let clash = BASE.replace(
        "name = \"Count\"\nwire = \"Count\"",
        "name = \"ID\"\nwire = \"Id2\"",
    );
    structs_gen(&gen_tree(&clash), false)
        .failure()
        .stderr(contains("two fields map to `id`"));
    let chan = BASE.replace("type = \"ext.Thing\"", "type = \"chan int\"");
    structs_gen(&gen_tree(&chan), false)
        .failure()
        .stderr(contains("cannot map Go type chan int"));
}

/// A copy of `tests/data/schema-tree`, the tree the unit tests use as well.
fn test_tree() -> tempfile::TempDir {
    fn copy(from: &std::path::Path, to: &std::path::Path) {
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
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/schema-tree"),
        dir.path(),
    );
    std::fs::write(dir.path().join("xtask.toml"), CONFIG).unwrap();
    dir
}

#[test]
fn both_commands_on_the_shared_tree() {
    let dir = test_tree();
    let mut out = schema_check(&dir)
        .failure()
        .stderr(contains("schema-check: 45 finding(s)"));
    for line in [
        "kind Inner.s/bad.Ptrs{p} ×1: expected struct Inner, got int",
        "unknown-key Outer.Zzz ×2: s/bad2: string \"set\"",
        "zero-omitempty Outer.When ×2: Thing.Get request",
        "unmapped sample snapshot 9",
        "external types (not checked): {\"pkg.Thing\"}",
    ] {
        out = out.stdout(contains(line));
    }
    structs_gen(&dir, true)
        .failure()
        .stderr(contains("is stale"));
    structs_gen(&dir, false)
        .success()
        .stdout(contains("(7 types)"));
    structs_gen(&dir, true)
        .success()
        .stdout(contains("up to date (7 types)"));
    let base = dir.path().join("docs/protocol/schema/nomad-1.6.5.toml");
    let mut text = std::fs::read_to_string(&base).unwrap();
    text.push_str("\n[types.\"Bad-Name\"]\nfields = []\n");
    std::fs::write(&base, text).unwrap();
    structs_gen(&dir, false)
        .failure()
        .stderr(contains("rustfmt:"));
}
