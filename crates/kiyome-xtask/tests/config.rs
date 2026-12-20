//! `xtask.toml` configures the product name and the similarity scan.

#![allow(clippy::unwrap_used)] // test-only crate

use std::path::PathBuf;

use kiyome_xtask::{load_config, run, similarity};

const FULL: &str = r#"
product = "acme"
[similarity]
corpus_envs = ["A_CORPUS_DIR", "B_CORPUS_DIR"]
sources = ["crates", "tools"]
[schema]
base = "spec/base.toml"
overlay = "spec/later.toml"
output = "gen/wire.rs"
title = "Acme wire types"
wire_corpus = "fixtures/wire"
[fixtures]
index_header = "x-acme-index"
"#;

fn root_with(config: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("xtask.toml"), config).unwrap();
    dir
}

#[test]
fn config_reads_every_key() {
    let dir = root_with(FULL);
    let config = load_config(dir.path()).unwrap();
    assert_eq!(config.product, "acme");
    assert_eq!(
        config.similarity.corpus_envs,
        ["A_CORPUS_DIR", "B_CORPUS_DIR"]
    );
    assert_eq!(
        config.similarity.sources,
        [PathBuf::from("crates"), PathBuf::from("tools")]
    );
    let schema = config.schema().unwrap();
    assert_eq!(schema.base, PathBuf::from("spec/base.toml"));
    assert_eq!(schema.overlay, Some(PathBuf::from("spec/later.toml")));
    assert_eq!(schema.output, PathBuf::from("gen/wire.rs"));
    assert_eq!(schema.title, "Acme wire types");
    assert_eq!(schema.wire_corpus, PathBuf::from("fixtures/wire"));
    assert_eq!(config.fixtures().unwrap().index_header, "x-acme-index");
    let minimal = root_with("product = \"p\"\n[similarity]\ncorpus_envs = []\nsources = []\n");
    let config = load_config(minimal.path()).unwrap();
    assert!(config.schema.is_none() && config.fixtures.is_none());
    assert!(format!("{:#}", config.schema().unwrap_err()).contains("[schema]"));
    assert!(format!("{:#}", config.fixtures().unwrap_err()).contains("[fixtures]"));
}

#[test]
fn missing_config_names_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let err = load_config(dir.path()).unwrap_err();
    assert!(format!("{err:#}").contains("xtask.toml"), "{err:#}");
    let dir = root_with("product = 1");
    assert!(format!("{:#}", load_config(dir.path()).unwrap_err()).contains("xtask.toml"));
}

// req: CR-4
#[test]
fn similarity_corpus_env_comes_from_config() {
    let dir = root_with(FULL);
    let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let shared = (0..40)
        .map(|i| format!("tok{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    std::fs::create_dir_all(dir.path().join("tools")).unwrap();
    std::fs::create_dir_all(dir.path().join("crates")).unwrap();
    std::fs::write(dir.path().join("tools/lib.rs"), &shared).unwrap();
    std::fs::write(a.path().join("other.go"), "package other").unwrap();
    std::fs::write(b.path().join("copied.go"), &shared).unwrap();
    let config = load_config(dir.path()).unwrap();
    let allow = similarity::AllowList::default();
    let env = |name: &str| match name {
        "A_CORPUS_DIR" => Some(a.path().to_path_buf()),
        "B_CORPUS_DIR" => Some(b.path().to_path_buf()),
        _ => None,
    };
    let found = similarity::scan_envs(dir.path(), &config.similarity, env, 30, &allow).unwrap();
    assert_eq!(found.len(), 1);
    assert!(
        found[0]
            .to_string()
            .starts_with("tools/lib.rs:1 shares 40 tokens with corpus copied.go:1")
    );
    // Only the second variable set: still scanned.
    let only_b = |n: &str| (n == "B_CORPUS_DIR").then(|| b.path().to_path_buf());
    assert_eq!(
        similarity::scan_envs(dir.path(), &config.similarity, only_b, 30, &allow)
            .unwrap()
            .len(),
        1
    );
    // None set: fails and names the variables.
    let err =
        similarity::scan_envs(dir.path(), &config.similarity, |_| None, 30, &allow).unwrap_err();
    assert!(err.to_string().contains("A_CORPUS_DIR"), "{err}");
}

#[test]
fn trace_title_names_the_product() {
    let dir = root_with(FULL);
    let root = dir.path().to_str().unwrap();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run(
        ["xtask", "--root", root, "trace", "--out", "o"].map(Into::into),
        &mut out,
        &mut err,
    );
    assert_eq!(code, 0, "{}", String::from_utf8_lossy(&err));
    let html = std::fs::read_to_string(dir.path().join("o/trace.html")).unwrap();
    assert!(html.contains("<title>acme traceability</title>"), "{html}");
}

#[test]
fn write_failures_are_reported() {
    let dir = root_with(FULL);
    let root = dir.path().to_str().unwrap();
    let go = |args: &[&str]| {
        let all = ["xtask", "--root", root]
            .into_iter()
            .chain(args.iter().copied());
        run(all.map(Into::into), &mut Vec::new(), &mut Vec::new())
    };
    assert_eq!(go(&["exemptions"]), 1); // no docs/ directory to write into
    std::fs::create_dir_all(dir.path().join("o/trace.json")).unwrap();
    assert_eq!(go(&["trace", "--out", "o"]), 1);
    std::fs::remove_dir_all(dir.path().join("o/trace.json")).unwrap();
    std::fs::create_dir_all(dir.path().join("o/trace.html")).unwrap();
    assert_eq!(go(&["trace", "--out", "o"]), 1);
}

#[test]
fn missing_tables_are_named() {
    let dir = root_with("product = \"p\"\n[similarity]\ncorpus_envs = []\nsources = []\n");
    std::fs::write(
        dir.path().join("s.toml"),
        "name = \"s\"\n[[step]]\nname = \"a\"\npath = \"/\"\n",
    )
    .unwrap();
    let root = dir.path().to_str().unwrap();
    for (args, table) in [
        (vec!["schema-check"], "[schema]"),
        (vec!["structs-gen"], "[schema]"),
        (
            vec![
                "fixtures",
                "record",
                "--target",
                "http://127.0.0.1:1",
                "s.toml",
            ],
            "[fixtures]",
        ),
    ] {
        let mut all = vec!["xtask", "--root", root];
        all.extend(args);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(all.into_iter().map(Into::into), &mut out, &mut err);
        let err = String::from_utf8(err).unwrap();
        assert_eq!(code, 1, "{err}");
        assert!(
            err.contains(&format!("xtask.toml has no {table} table")),
            "{err}"
        );
    }
}
