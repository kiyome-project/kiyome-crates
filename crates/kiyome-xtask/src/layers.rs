//! Crate dependency layering (spec 03 §2).
//!
//! Every workspace crate is assigned a layer in `xtask/layers.toml`. A crate may
//! depend (normal or build dependencies) only on workspace crates in a strictly
//! lower layer. `[[forbid]]` entries additionally ban packages anywhere in a
//! crate's transitive normal/build dependency graph (e.g. no tokio in the
//! scheduler).

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde::Deserialize;

/// Layering rules.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Crate name → layer number.
    pub layers: BTreeMap<String, u32>,
    /// Workspace members that are not part of the product graph (e.g. `xtask`).
    #[serde(default)]
    pub exempt: BTreeSet<String>,
    /// Transitive dependency bans.
    #[serde(default)]
    pub forbid: Vec<Forbid>,
}

/// A transitive dependency ban.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Forbid {
    /// The crate the ban applies to.
    #[serde(rename = "crate")]
    pub krate: String,
    /// Package names that must not appear in its dependency graph.
    pub packages: Vec<String>,
}

impl Config {
    /// Loads the configuration from a TOML file.
    ///
    /// # Errors
    /// Fails if the file cannot be read or parsed.
    pub fn load(path: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
    }
}

/// The subset of `cargo metadata --format-version 1` used by xtask.
#[derive(Debug, Deserialize)]
pub struct Metadata {
    /// All packages in the dependency graph.
    pub packages: Vec<Package>,
    /// Package IDs of workspace members.
    pub workspace_members: Vec<String>,
    /// The resolved dependency graph.
    pub resolve: Option<Resolve>,
}

/// A package.
#[derive(Debug, Deserialize)]
pub struct Package {
    /// Package name.
    pub name: String,
    /// Package ID.
    pub id: String,
    /// Path to its `Cargo.toml`.
    pub manifest_path: PathBuf,
    /// Declared dependencies.
    pub dependencies: Vec<Dependency>,
}

/// A declared dependency.
#[derive(Debug, Deserialize)]
pub struct Dependency {
    /// Dependency package name.
    pub name: String,
    /// `null` (normal), `"dev"` or `"build"`.
    pub kind: Option<String>,
    /// Set for path dependencies.
    pub path: Option<PathBuf>,
}

/// The resolve graph.
#[derive(Debug, Deserialize)]
pub struct Resolve {
    /// Graph nodes.
    pub nodes: Vec<Node>,
}

/// A node in the resolve graph.
#[derive(Debug, Deserialize)]
pub struct Node {
    /// Package ID.
    pub id: String,
    /// Resolved dependencies.
    pub deps: Vec<NodeDep>,
}

/// A resolved dependency edge.
#[derive(Debug, Deserialize)]
pub struct NodeDep {
    /// Target package ID.
    pub pkg: String,
    /// Kinds of this edge.
    pub dep_kinds: Vec<DepKind>,
}

/// The kind of a resolved edge.
#[derive(Debug, Deserialize)]
pub struct DepKind {
    /// `null` (normal), `"dev"` or `"build"`.
    pub kind: Option<String>,
}

impl Metadata {
    /// Parses metadata JSON.
    ///
    /// # Errors
    /// Fails on invalid JSON.
    pub fn parse(json: &str) -> Result<Self> {
        serde_json::from_str(json).context("parsing cargo metadata")
    }

    /// Loads metadata from `file`, or runs `cargo metadata` in `root`.
    ///
    /// # Errors
    /// Fails if cargo fails or the output cannot be parsed.
    pub fn load(root: &Path, file: Option<&Path>) -> Result<Self> {
        if let Some(file) = file {
            let text = std::fs::read_to_string(file)
                .with_context(|| format!("reading {}", file.display()))?;
            return Self::parse(&text);
        }
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let output = Command::new(cargo)
            .args(["metadata", "--format-version", "1"])
            .current_dir(root)
            .output()
            .context("running cargo metadata")?;
        if !output.status.success() {
            bail!(
                "cargo metadata failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Self::parse(&String::from_utf8_lossy(&output.stdout))
    }

    /// Workspace crates as (name, crate directory).
    #[must_use]
    pub fn workspace_crates(&self) -> Vec<(String, PathBuf)> {
        let members: BTreeSet<&str> = self.workspace_members.iter().map(String::as_str).collect();
        self.packages
            .iter()
            .filter(|p| members.contains(p.id.as_str()))
            .map(|p| {
                let dir = p
                    .manifest_path
                    .parent()
                    .map_or_else(PathBuf::new, Path::to_path_buf);
                (p.name.clone(), dir)
            })
            .collect()
    }
}

fn is_runtime(kind: Option<&str>) -> bool {
    kind != Some("dev")
}

/// Checks the layering rules and returns human-readable violations.
#[must_use]
pub fn check(meta: &Metadata, config: &Config) -> Vec<String> {
    let mut violations = Vec::new();
    let members: BTreeSet<&str> = meta.workspace_members.iter().map(String::as_str).collect();
    let workspace: Vec<&Package> = meta
        .packages
        .iter()
        .filter(|p| members.contains(p.id.as_str()))
        .collect();

    for pkg in &workspace {
        if config.exempt.contains(&pkg.name) {
            continue;
        }
        let Some(&own) = config.layers.get(&pkg.name) else {
            violations.push(format!(
                "{}: no layer assigned in xtask/layers.toml",
                pkg.name
            ));
            continue;
        };
        for dep in pkg
            .dependencies
            .iter()
            .filter(|d| d.path.is_some() && is_runtime(d.kind.as_deref()))
        {
            match config.layers.get(&dep.name) {
                Some(&layer) if layer < own => {}
                Some(&layer) => violations.push(format!(
                    "{} (layer {own}) must not depend on {} (layer {layer})",
                    pkg.name, dep.name
                )),
                None => violations.push(format!(
                    "{} depends on {}, which has no layer",
                    pkg.name, dep.name
                )),
            }
        }
    }

    for name in config.layers.keys() {
        if !workspace.iter().any(|p| &p.name == name) {
            violations.push(format!("xtask/layers.toml: unknown crate {name}"));
        }
    }

    violations.extend(check_forbidden(meta, config));
    violations
}

fn check_forbidden(meta: &Metadata, config: &Config) -> Vec<String> {
    let mut violations = Vec::new();
    let Some(resolve) = &meta.resolve else {
        if !config.forbid.is_empty() {
            violations
                .push("cargo metadata has no resolve graph; cannot check [[forbid]]".to_owned());
        }
        return violations;
    };
    let names: HashMap<&str, &str> = meta
        .packages
        .iter()
        .map(|p| (p.id.as_str(), p.name.as_str()))
        .collect();
    let nodes: HashMap<&str, &Node> = resolve.nodes.iter().map(|n| (n.id.as_str(), n)).collect();

    for rule in &config.forbid {
        let Some(start) = meta.packages.iter().find(|p| p.name == rule.krate) else {
            violations.push(format!("[[forbid]]: unknown crate {}", rule.krate));
            continue;
        };
        // Breadth-first search over runtime edges, remembering the path for the report.
        let mut parent: HashMap<&str, &str> = HashMap::new();
        let mut queue = VecDeque::from([start.id.as_str()]);
        while let Some(id) = queue.pop_front() {
            let Some(node) = nodes.get(id) else { continue };
            for dep in &node.deps {
                if !dep.dep_kinds.iter().any(|k| is_runtime(k.kind.as_deref())) {
                    continue;
                }
                let target = dep.pkg.as_str();
                if target == start.id || parent.contains_key(target) {
                    continue;
                }
                parent.insert(target, id);
                let name = names.get(target).copied().unwrap_or(target);
                if rule.packages.iter().any(|p| p == name) {
                    let mut path = vec![name];
                    let mut cur = id;
                    while cur != start.id {
                        path.push(names.get(cur).copied().unwrap_or(cur));
                        cur = parent.get(cur).copied().unwrap_or(start.id.as_str());
                    }
                    path.push(&rule.krate);
                    path.reverse();
                    violations.push(format!(
                        "{} must not depend on {name}: {}",
                        rule.krate,
                        path.join(" -> ")
                    ));
                }
                queue.push_back(target);
            }
        }
    }
    violations
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn pkg(name: &str, deps: &[(&str, Option<&str>, bool)]) -> serde_json::Value {
        json!({
            "name": name,
            "id": format!("{name}-id"),
            "manifest_path": format!("/ws/crates/{name}/Cargo.toml"),
            "dependencies": deps.iter().map(|(d, kind, path)| json!({
                "name": d,
                "kind": kind,
                "path": if *path { Some(format!("/ws/crates/{d}")) } else { None },
            })).collect::<Vec<_>>(),
        })
    }

    fn node(name: &str, deps: &[(&str, Option<&str>)]) -> serde_json::Value {
        json!({
            "id": format!("{name}-id"),
            "deps": deps.iter().map(|(d, kind)| json!({
                "pkg": format!("{d}-id"),
                "dep_kinds": [{ "kind": kind }],
            })).collect::<Vec<_>>(),
        })
    }

    fn metadata() -> Metadata {
        let value = json!({
            "packages": [
                pkg("core", &[]),
                pkg("sched", &[("core", None, true), ("testkit", Some("dev"), true), ("mio", None, false)]),
                pkg("server", &[("sched", None, true)]),
                pkg("testkit", &[("core", None, true)]),
                pkg("xtask", &[]),
                pkg("mio", &[]),
                pkg("libc", &[]),
                pkg("tokio", &[("mio", None)].iter().map(|(n, k)| (*n, *k, false)).collect::<Vec<_>>()),
            ],
            "workspace_members": ["core-id", "sched-id", "server-id", "testkit-id", "xtask-id"],
            "resolve": { "nodes": [
                node("core", &[]),
                node("sched", &[("core", None), ("testkit", Some("dev")), ("tokio", None)]),
                node("tokio", &[("mio", None), ("libc", Some("build"))]),
                node("mio", &[("libc", None)]),
                node("libc", &[]),
                node("server", &[("sched", None)]),
                node("testkit", &[("core", None)]),
                node("xtask", &[]),
            ]},
        });
        serde_json::from_value(value).unwrap()
    }

    fn config(text: &str) -> Config {
        toml::from_str(text).unwrap()
    }

    const OK: &str = r#"
        exempt = ["xtask"]
        [layers]
        core = 0
        testkit = 1
        sched = 1
        server = 2
    "#;

    #[test]
    fn valid_layering_passes() {
        assert_eq!(check(&metadata(), &config(OK)), Vec::<String>::new());
    }

    #[test]
    fn upward_or_sideways_dependency_fails() {
        let cfg = config(&OK.replace("server = 2", "server = 1"));
        assert_eq!(
            check(&metadata(), &cfg),
            vec!["server (layer 1) must not depend on sched (layer 1)"]
        );
    }

    #[test]
    fn missing_and_unknown_layers_fail() {
        let cfg = config(&OK.replace("server = 2", "ghost = 3"));
        let v = check(&metadata(), &cfg);
        assert!(v.contains(&"server: no layer assigned in xtask/layers.toml".to_owned()));
        assert!(v.contains(&"xtask/layers.toml: unknown crate ghost".to_owned()));
    }

    #[test]
    fn dependency_without_layer_fails() {
        let cfg = config(&OK.replace("core = 0\n", ""));
        let v = check(&metadata(), &cfg);
        assert!(v.contains(&"sched depends on core, which has no layer".to_owned()));
        assert!(v.contains(&"core: no layer assigned in xtask/layers.toml".to_owned()));
    }

    #[test]
    fn forbidden_transitive_dependency_is_reported_with_path() {
        let cfg = config(&format!(
            "{OK}\n[[forbid]]\ncrate = \"server\"\npackages = [\"libc\"]\n"
        ));
        assert_eq!(
            check(&metadata(), &cfg),
            vec!["server must not depend on libc: server -> sched -> tokio -> libc"]
        );
    }

    #[test]
    fn dev_only_edges_are_ignored_for_forbid() {
        let cfg = config(&format!(
            "{OK}\n[[forbid]]\ncrate = \"sched\"\npackages = [\"testkit\"]\n"
        ));
        assert_eq!(check(&metadata(), &cfg), Vec::<String>::new());
    }

    #[test]
    fn forbid_unknown_crate_or_missing_resolve() {
        let cfg = config(&format!(
            "{OK}\n[[forbid]]\ncrate = \"nope\"\npackages = [\"x\"]\n"
        ));
        assert_eq!(
            check(&metadata(), &cfg),
            vec!["[[forbid]]: unknown crate nope"]
        );

        let mut meta = metadata();
        meta.resolve = None;
        let cfg = config(&format!(
            "{OK}\n[[forbid]]\ncrate = \"sched\"\npackages = [\"x\"]\n"
        ));
        assert_eq!(
            check(&meta, &cfg),
            vec!["cargo metadata has no resolve graph; cannot check [[forbid]]"]
        );
        assert_eq!(check(&meta, &config(OK)), Vec::<String>::new());
    }

    #[test]
    fn workspace_crates_lists_members_with_dirs() {
        let crates = metadata().workspace_crates();
        assert_eq!(crates.len(), 5);
        assert!(crates.contains(&("core".to_owned(), PathBuf::from("/ws/crates/core"))));
    }

    #[test]
    fn load_from_file_and_errors() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("meta.json");
        std::fs::write(
            &file,
            serde_json::to_string(&json!({"packages": [], "workspace_members": []})).unwrap(),
        )
        .unwrap();
        let meta = Metadata::load(dir.path(), Some(&file)).unwrap();
        assert!(meta.packages.is_empty() && meta.resolve.is_none());
        assert!(Metadata::load(dir.path(), Some(&dir.path().join("missing"))).is_err());
        assert!(Metadata::parse("{").is_err());
        assert!(Config::load(&dir.path().join("missing.toml")).is_err());
        std::fs::write(dir.path().join("bad.toml"), "layers = 1").unwrap();
        assert!(Config::load(&dir.path().join("bad.toml")).is_err());
    }

    #[test]
    fn cargo_metadata_failure_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let err = Metadata::load(dir.path(), None).unwrap_err();
        assert!(err.to_string().contains("cargo metadata failed"));
    }

    // req: ARC-2
    #[test]
    fn real_workspace_respects_layers() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .unwrap();
        let meta = Metadata::load(root, None).unwrap();
        let cfg = Config::load(&root.join("xtask/layers.toml")).unwrap();
        assert_eq!(check(&meta, &cfg), Vec::<String>::new());
    }
}
