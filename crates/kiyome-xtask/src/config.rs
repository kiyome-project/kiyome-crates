//! `xtask.toml`: the per-product configuration of the shared gates.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

/// File name, relative to the workspace root.
pub const FILE: &str = "xtask.toml";

/// Product configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    /// Product name, used in report titles.
    pub product: String,
    /// Clean-room similarity scan.
    pub similarity: Similarity,
    /// Wire-schema checks and generation.
    pub schema: Option<Schema>,
    /// Fixture recording.
    pub fixtures: Option<Fixtures>,
}

/// Where the similarity scan looks.
#[derive(Debug, Clone, Deserialize)]
pub struct Similarity {
    /// Environment variables that name reference-corpus directories.
    pub corpus_envs: Vec<String>,
    /// Directories (relative to the root) whose Rust sources are scanned.
    pub sources: Vec<PathBuf>,
}

/// The `[schema]` table: the wire schema and what is generated from it.
#[derive(Debug, Clone, Deserialize)]
pub struct Schema {
    /// The base schema file, relative to the root; `samples.toml` sits next to it.
    pub base: PathBuf,
    /// The overlay of later changes, if any.
    pub overlay: Option<PathBuf>,
    /// The generated Rust module.
    pub output: PathBuf,
    /// What the generated module's docs call the types.
    pub title: String,
    /// The recorded wire corpus (`kiyome_testkit::wire` layout).
    pub wire_corpus: PathBuf,
    /// Encoder for the generated re-encode helper: `"consul"` for Consul's
    /// rules; absent for the default (Nomad's) rules. Any other value fails.
    pub codec: Option<String>,
}

/// The `[fixtures]` table.
#[derive(Debug, Clone, Deserialize)]
pub struct Fixtures {
    /// Response header carrying the index a step's `index_above` wait compares.
    pub index_header: String,
}

impl Config {
    /// The `[schema]` table.
    ///
    /// # Errors
    /// Fails if the table is missing.
    pub fn schema(&self) -> Result<&Schema> {
        self.schema
            .as_ref()
            .context("xtask.toml has no [schema] table")
    }

    /// The `[fixtures]` table.
    ///
    /// # Errors
    /// Fails if the table is missing.
    pub fn fixtures(&self) -> Result<&Fixtures> {
        self.fixtures
            .as_ref()
            .context("xtask.toml has no [fixtures] table")
    }
}

/// Reads `<root>/xtask.toml`.
///
/// # Errors
/// Fails if the file is missing or malformed; the message names the file.
pub fn load_config(root: &Path) -> Result<Config> {
    let path = root.join(FILE);
    let text =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
}

/// The `[schema]` table matching `tests/data/schema-tree`, for the unit tests.
#[cfg(test)]
pub(crate) fn tree_schema() -> Schema {
    Schema {
        base: "docs/protocol/schema/nomad-1.6.5.toml".into(),
        overlay: Some("docs/protocol/schema/nomad-2.0.7.toml".into()),
        output: "crates/ronin-structs/src/generated.rs".into(),
        title: "Nomad wire types".into(),
        wire_corpus: "fixtures/wire/rpc".into(),
        codec: None,
    }
}
