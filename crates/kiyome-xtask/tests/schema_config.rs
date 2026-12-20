//! `[schema]` in xtask.toml: which files `schema-check` and `structs-gen` read and write.

#![allow(clippy::unwrap_used)] // test-only crate

mod common;

use common::{contains, xtask};

const BASE: &str =
    "[types.Thing]\n[[types.Thing.fields]]\nname = \"ID\"\nwire = \"ID\"\ntype = \"string\"\n";

/// A tree whose schema files, output and corpus have names no default would guess.
fn tree() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(
        root.join("xtask.toml"),
        r#"product = "p"
[similarity]
corpus_envs = []
sources = []
[schema]
base = "spec/base.toml"
overlay = "spec/later.toml"
output = "gen/out/wire.rs"
title = "Acme wire types"
wire_corpus = "corpus/wire"
"#,
    )
    .unwrap();
    std::fs::create_dir_all(root.join("spec")).unwrap();
    std::fs::create_dir_all(root.join("corpus/wire")).unwrap();
    std::fs::create_dir_all(root.join("fixtures/api/recorded")).unwrap();
    std::fs::write(root.join("spec/base.toml"), BASE).unwrap();
    std::fs::write(root.join("spec/later.toml"), "").unwrap();
    std::fs::write(
        root.join("spec/samples.toml"),
        "[json]\n\"t/read\" = \"Thing\"\n",
    )
    .unwrap();
    std::fs::write(
        root.join("fixtures/api/recorded/t.json"),
        r#"{"scenario":"t","steps":[{"name":"read","response":{"status":200,"body":{"ID":"a","Extra":1}}}]}"#,
    )
    .unwrap();
    dir
}

// req: WIRE-007
#[test]
fn config_selects_schema_files() {
    let dir = tree();
    let root = dir.path();
    xtask()
        .arg("--root")
        .arg(root)
        .arg("structs-gen")
        .assert()
        .success()
        .stdout(contains("wrote gen/out/wire.rs (1 types)"));
    assert!(root.join("gen/out/wire.rs").is_file());
    // The overlay named in the config is the one applied.
    std::fs::write(
        root.join("spec/later.toml"),
        "[types.Thing]\nadd = [{ name = \"Extra\", wire = \"Extra\", type = \"int\", evidence = \"e\" }]\n",
    )
    .unwrap();
    xtask()
        .arg("--root")
        .arg(root)
        .arg("schema-check")
        .assert()
        .success()
        .stdout(contains("schema-check: ok"));
    std::fs::write(root.join("spec/later.toml"), "").unwrap();
    xtask()
        .arg("--root")
        .arg(root)
        .arg("schema-check")
        .assert()
        .failure()
        .stdout(contains("unknown-key Thing.Extra"));
}

#[test]
fn generated_code_names_the_shared_codec() {
    let dir = tree();
    xtask()
        .arg("--root")
        .arg(dir.path())
        .arg("structs-gen")
        .assert()
        .success();
    let code = std::fs::read_to_string(dir.path().join("gen/out/wire.rs")).unwrap();
    assert!(code.contains("kiyome_codec::from_slice"), "{code}");
    assert!(code.contains("use kiyome_gotypes::"), "{code}");
    assert!(code.contains("Acme wire types"), "{code}");
    assert!(!code.contains("ronin"), "{code}");
}
