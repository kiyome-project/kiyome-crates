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
    /// Wire-schema checks; the keys are defined with the schema gates.
    pub schema: Option<Schema>,
    /// Fixture tooling; the keys are defined with the fixture gates.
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

/// Placeholder for the `[schema]` table.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Schema {}

/// Placeholder for the `[fixtures]` table.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Fixtures {}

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
