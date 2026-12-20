//! Integrity check for vendored UI assets (spec 07 §1).
//!
//! `ui/vendor.lock` lists `sha256  file` for every file in `ui/vendor/`
//! (written by `devenv/scripts/ui-vendor.sh`). The check fails on changed,
//! missing or unlisted files, so assets cannot drift from their recorded
//! upstream versions unnoticed.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};

/// Lock file, relative to the workspace root.
pub const LOCK: &str = "ui/vendor.lock";
/// Vendored directory, relative to the workspace root.
pub const DIR: &str = "ui/vendor";

/// Parses `sha256  name` lines, ignoring comments and blank lines.
#[must_use]
pub fn parse_lock(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once(char::is_whitespace))
        .map(|(hash, name)| (name.trim().to_owned(), hash.to_owned()))
        .collect()
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hex = String::with_capacity(64);
    for byte in Sha256::digest(data) {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Compares the vendored files under `root` with the lock file.
///
/// # Errors
/// Fails if the lock file or the directory cannot be read.
pub fn check(root: &Path) -> Result<Vec<String>> {
    let lock_path = root.join(LOCK);
    let lock = parse_lock(
        &std::fs::read_to_string(&lock_path)
            .with_context(|| format!("reading {}", lock_path.display()))?,
    );
    let dir = root.join(DIR);
    let mut actual = BTreeMap::new();
    for entry in std::fs::read_dir(&dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        actual.insert(name, sha256_hex(&std::fs::read(entry.path())?));
    }
    let mut problems = Vec::new();
    for (name, hash) in &lock {
        match actual.get(name) {
            None => problems.push(format!("{DIR}/{name}: listed in {LOCK} but missing")),
            Some(found) if found != hash => {
                problems.push(format!("{DIR}/{name}: checksum differs from {LOCK}"));
            }
            Some(_) => {}
        }
    }
    problems.extend(
        actual
            .keys()
            .filter(|name| !lock.contains_key(*name))
            .map(|name| format!("{DIR}/{name}: not listed in {LOCK}")),
    );
    Ok(problems)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workspace(files: &[(&str, &str)], lock: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(DIR)).unwrap();
        for (name, content) in files {
            std::fs::write(dir.path().join(DIR).join(name), content).unwrap();
        }
        std::fs::write(dir.path().join(LOCK), lock).unwrap();
        dir
    }

    #[test]
    fn parses_sha256sum_output() {
        let lock = parse_lock("# comment\n\nabc  a.js\ndef  b.css\n");
        assert_eq!(lock.get("a.js").map(String::as_str), Some("abc"));
        assert_eq!(lock.len(), 2);
    }

    #[test]
    fn matching_files_pass() {
        let hash = sha256_hex(b"x");
        assert_eq!(
            hash,
            "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881"
        );
        let dir = workspace(&[("a.js", "x")], &format!("{hash}  a.js\n"));
        assert_eq!(check(dir.path()).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn changed_missing_and_unlisted_files_fail() {
        let hash = sha256_hex(b"x");
        let dir = workspace(
            &[("a.js", "changed"), ("extra.css", "")],
            &format!("{hash}  a.js\n{hash}  gone.svg\n"),
        );
        assert_eq!(
            check(dir.path()).unwrap(),
            vec![
                "ui/vendor/a.js: checksum differs from ui/vendor.lock",
                "ui/vendor/gone.svg: listed in ui/vendor.lock but missing",
                "ui/vendor/extra.css: not listed in ui/vendor.lock",
            ]
        );
    }

    #[test]
    fn missing_lock_or_directory_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(check(dir.path()).is_err());
        std::fs::create_dir_all(dir.path().join("ui")).unwrap();
        std::fs::write(dir.path().join(LOCK), "").unwrap();
        assert!(check(dir.path()).is_err());
    }
}
