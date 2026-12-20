//! Clean-room similarity scanner (spec 02 §2, CR-4).
//!
//! Finds token runs of at least `min_tokens` that our sources share with a
//! reference corpus, using winnowing fingerprints (Schleimer, Wilkerson, Aiken
//! 2003) to find candidates and exact token comparison to measure each match.
//!
//! The output is deliberately limited to pass/fail and `file:line` pointers;
//! it never prints corpus text, so running it does not expose the corpus.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use walkdir::WalkDir;

use crate::config::Similarity;

/// k-gram length. With window `W`, any shared run of `K + W - 1` tokens is
/// guaranteed to share a fingerprint.
pub const K: usize = 15;
/// Winnowing window size.
pub const W: usize = 16;

/// Corpus file extensions that are scanned.
pub const CORPUS_EXTENSIONS: [&str; 7] = ["go", "proto", "hcl", "js", "ts", "hbs", "rs"];

/// Extensions of our own sources that are scanned.
pub const SOURCE_EXTENSIONS: [&str; 7] = ["rs", "go", "sh", "html", "js", "css", "proto"];

/// A token and the 1-based line it starts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    /// Normalised token text.
    pub text: String,
    /// Source line.
    pub line: usize,
}

/// Splits source text into identifier/number tokens (lowercased) and single punctuation characters.
#[must_use]
pub fn tokenize(text: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut line = 1;
    let mut current = String::new();
    let mut start_line = 1;
    for ch in text.chars() {
        if ch.is_alphanumeric() || ch == '_' {
            if current.is_empty() {
                start_line = line;
            }
            current.extend(ch.to_lowercase());
            continue;
        }
        if !current.is_empty() {
            tokens.push(Token {
                text: std::mem::take(&mut current),
                line: start_line,
            });
        }
        if ch == '\n' {
            line += 1;
        } else if !ch.is_whitespace() {
            tokens.push(Token {
                text: ch.to_string(),
                line,
            });
        }
    }
    if !current.is_empty() {
        tokens.push(Token {
            text: current,
            line: start_line,
        });
    }
    tokens
}

/// FNV-1a hash of the k-gram starting at each position.
fn kgram_hashes(tokens: &[Token]) -> Vec<u64> {
    tokens
        .windows(K)
        .map(|gram| {
            let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
            for token in gram {
                for byte in token.text.bytes().chain(std::iter::once(0)) {
                    hash ^= u64::from(byte);
                    hash = hash.wrapping_mul(0x0100_0000_01b3);
                }
            }
            hash
        })
        .collect()
}

/// Winnowing: the minimum hash (rightmost on ties) of each window of `W` k-gram hashes.
/// Returns `(hash, token position)` pairs, without consecutive duplicates.
#[must_use]
pub fn fingerprints(tokens: &[Token]) -> Vec<(u64, usize)> {
    let hashes = kgram_hashes(tokens);
    let mut selected: Vec<(u64, usize)> = Vec::new();
    let window = W.min(hashes.len()).max(1);
    for (start, win) in hashes.windows(window).enumerate() {
        let mut best = 0;
        for (i, h) in win.iter().enumerate() {
            if win.get(best).is_some_and(|b| h <= b) {
                best = i;
            }
        }
        if let Some(&hash) = win.get(best) {
            let pos = start + best;
            if selected.last() != Some(&(hash, pos)) {
                selected.push((hash, pos));
            }
        }
    }
    selected
}

/// Accepted fingerprints (hex), one per line; `#` starts a comment.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AllowList(BTreeSet<u64>);

impl AllowList {
    /// Parses an allow-list.
    ///
    /// # Errors
    /// Fails on malformed entries.
    pub fn parse(text: &str) -> Result<Self> {
        let mut set = BTreeSet::new();
        for (i, line) in text.lines().enumerate() {
            let entry = line.split('#').next().unwrap_or_default().trim();
            if entry.is_empty() {
                continue;
            }
            let value = u64::from_str_radix(entry, 16)
                .with_context(|| format!("allow-list line {}: {entry:?}", i + 1))?;
            set.insert(value);
        }
        Ok(Self(set))
    }

    /// Loads the allow-list if it exists.
    ///
    /// # Errors
    /// Fails if the file exists but is unreadable or malformed.
    pub fn load_optional(path: &Path) -> Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }
}

/// A shared token run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    /// Scanned file (relative to the workspace root).
    pub file: String,
    /// Line in the scanned file where the run starts.
    pub line: usize,
    /// Corpus file (relative to the corpus root).
    pub corpus_file: String,
    /// Line in the corpus file where the run starts.
    pub corpus_line: usize,
    /// Run length in tokens.
    pub tokens: usize,
    /// Fingerprint to put in the allow-list if the match is accepted.
    pub fingerprint: u64,
}

impl fmt::Display for Match {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{} shares {} tokens with corpus {}:{} (fingerprint {:016x})",
            self.file, self.line, self.tokens, self.corpus_file, self.corpus_line, self.fingerprint
        )
    }
}

struct Indexed {
    path: String,
    tokens: Vec<Token>,
}

fn collect(root: &Path, dirs: &[PathBuf], extensions: &[&str]) -> Result<Vec<Indexed>> {
    let mut out = Vec::new();
    for dir in dirs {
        if !dir.is_dir() {
            bail!("source directory {} does not exist", dir.display());
        }
        for entry in WalkDir::new(dir).sort_by_file_name() {
            let entry = entry.with_context(|| format!("walking {}", dir.display()))?;
            let path = entry.path();
            let wanted = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| extensions.contains(&e));
            if !wanted || path.components().any(|c| c.as_os_str() == "target") {
                continue;
            }
            let bytes =
                std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
            let text = String::from_utf8_lossy(&bytes);
            let rel = path
                .strip_prefix(root)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push(Indexed {
                path: rel,
                tokens: tokenize(&text),
            });
        }
    }
    Ok(out)
}

/// Length of the maximal common run through positions `a` and `b`, and its start offsets.
fn extend(xs: &[Token], a: usize, ys: &[Token], b: usize) -> (usize, usize, usize) {
    let mut back = 0;
    while back < a.min(b)
        && xs.get(a - back - 1).map(|t| &t.text) == ys.get(b - back - 1).map(|t| &t.text)
    {
        back += 1;
    }
    let mut fwd = 0;
    while let (Some(x), Some(y)) = (xs.get(a + fwd), ys.get(b + fwd)) {
        if x.text != y.text {
            break;
        }
        fwd += 1;
    }
    (back + fwd, a - back, b - back)
}

/// Compares `candidates` against `corpus` and returns runs of at least `min_tokens`.
#[must_use]
fn compare(
    candidates: &[Indexed],
    corpus: &[Indexed],
    min_tokens: usize,
    allow: &AllowList,
) -> Vec<Match> {
    let mut index: HashMap<u64, Vec<(usize, usize)>> = HashMap::new();
    for (file, doc) in corpus.iter().enumerate() {
        for (hash, pos) in fingerprints(&doc.tokens) {
            index.entry(hash).or_default().push((file, pos));
        }
    }
    let mut matches = Vec::new();
    for doc in candidates {
        let mut seen: BTreeSet<(usize, usize, usize)> = BTreeSet::new();
        for (hash, pos) in fingerprints(&doc.tokens) {
            if allow.0.contains(&hash) {
                continue;
            }
            for &(file, cpos) in index.get(&hash).map(Vec::as_slice).unwrap_or_default() {
                let Some(other) = corpus.get(file) else {
                    continue;
                };
                let (len, start, cstart) = extend(&doc.tokens, pos, &other.tokens, cpos);
                if len < min_tokens || !seen.insert((start, file, cstart)) {
                    continue;
                }
                matches.push(Match {
                    file: doc.path.clone(),
                    line: doc.tokens.get(start).map_or(0, |t| t.line),
                    corpus_file: other.path.clone(),
                    corpus_line: other.tokens.get(cstart).map_or(0, |t| t.line),
                    tokens: len,
                    fingerprint: hash,
                });
            }
        }
    }
    matches
}

/// Scans the sources under `sources` (relative to `root`) against `corpus`.
///
/// # Errors
/// Fails if the corpus is missing or a file cannot be read.
pub fn scan(
    root: &Path,
    sources: &[PathBuf],
    corpus: &Path,
    min_tokens: usize,
    allow: &AllowList,
) -> Result<Vec<Match>> {
    if !corpus.is_dir() {
        bail!("corpus directory {} does not exist", corpus.display());
    }
    let dirs: Vec<PathBuf> = sources.iter().map(|s| root.join(s)).collect();
    let ours = collect(root, &dirs, &SOURCE_EXTENSIONS)?;
    let theirs = collect(corpus, &[corpus.to_path_buf()], &CORPUS_EXTENSIONS)?;
    Ok(compare(&ours, &theirs, min_tokens, allow))
}

/// Scans against every corpus whose environment variable (from `config`) is set.
///
/// # Errors
/// Fails if no variable is set, or as [`scan`].
pub fn scan_envs(
    root: &Path,
    config: &Similarity,
    env: impl Fn(&str) -> Option<PathBuf>,
    min_tokens: usize,
    allow: &AllowList,
) -> Result<Vec<Match>> {
    let corpora: Vec<PathBuf> = config.corpus_envs.iter().filter_map(|n| env(n)).collect();
    if corpora.is_empty() {
        bail!("none of {} is set", config.corpus_envs.join(", "));
    }
    let mut found = Vec::new();
    for corpus in &corpora {
        found.extend(scan(root, &config.sources, corpus, min_tokens, allow)?);
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(n: usize, prefix: &str) -> String {
        (0..n)
            .map(|i| format!("{prefix}{i}"))
            .collect::<Vec<_>>()
            .join(" ")
    }

    #[test]
    fn tokenizer_normalises_and_tracks_lines() {
        let tokens = tokenize("Foo_bar(x)\n  // Hi\nz");
        let texts: Vec<&str> = tokens.iter().map(|t| t.text.as_str()).collect();
        assert_eq!(texts, ["foo_bar", "(", "x", ")", "/", "/", "hi", "z"]);
        assert_eq!(tokens.last().unwrap().line, 3);
        assert_eq!(tokenize(""), Vec::<Token>::new());
    }

    #[test]
    fn short_inputs_have_no_fingerprints() {
        assert_eq!(fingerprints(&tokenize(&words(K - 1, "a"))), Vec::new());
        assert_eq!(fingerprints(&tokenize(&words(K, "a"))).len(), 1);
    }

    // req: CR-4
    #[test]
    fn detects_shared_runs_at_threshold() {
        let shared = words(40, "s");
        let ours = vec![Indexed {
            path: "ours.rs".into(),
            tokens: tokenize(&format!("fn x() {{}}\n{shared}\nend")),
        }];
        let theirs = vec![Indexed {
            path: "theirs.go".into(),
            tokens: tokenize(&format!("package p\n\n{shared}")),
        }];
        let found = compare(&ours, &theirs, 30, &AllowList::default());
        assert_eq!(found.len(), 1);
        let m = &found[0];
        assert_eq!(
            (
                m.file.as_str(),
                m.line,
                m.corpus_file.as_str(),
                m.corpus_line
            ),
            ("ours.rs", 2, "theirs.go", 3)
        );
        assert_eq!(m.tokens, 40);
        let text = m.to_string();
        assert!(text.starts_with("ours.rs:2 shares 40 tokens with corpus theirs.go:3"));
        assert!(!text.contains("s1"), "output must not contain corpus text");

        assert_eq!(
            compare(&ours, &theirs, 41, &AllowList::default()),
            Vec::new()
        );
        let allow = AllowList::parse(&format!("{:x} # accepted\n", m.fingerprint)).unwrap();
        let rest = compare(&ours, &theirs, 30, &allow);
        assert!(rest.iter().all(|r| r.fingerprint != m.fingerprint));
    }

    #[test]
    fn guarantees_detection_at_k_plus_w_minus_1() {
        // Any shared run of K + W - 1 tokens must be found, wherever it sits.
        let shared = words(K + W - 1, "g");
        for pad in 0..5 {
            let ours = vec![Indexed {
                path: "o".into(),
                tokens: tokenize(&format!("{} {shared}", words(pad, "p"))),
            }];
            let theirs = vec![Indexed {
                path: "t".into(),
                tokens: tokenize(&format!("{shared} {}", words(pad, "q"))),
            }];
            assert!(
                !compare(&ours, &theirs, K + W - 1, &AllowList::default()).is_empty(),
                "pad {pad}"
            );
        }
    }

    #[test]
    fn unrelated_sources_do_not_match() {
        let ours = vec![Indexed {
            path: "o".into(),
            tokens: tokenize(&words(100, "a")),
        }];
        let theirs = vec![Indexed {
            path: "t".into(),
            tokens: tokenize(&words(100, "b")),
        }];
        assert_eq!(
            compare(&ours, &theirs, 30, &AllowList::default()),
            Vec::new()
        );
    }

    #[test]
    fn allow_list_parsing() {
        let list = AllowList::parse("# header\n\n00ff # x\nABC\n").unwrap();
        assert_eq!(list, AllowList(BTreeSet::from([0xff, 0xabc])));
        assert!(AllowList::parse("zz").is_err());
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            AllowList::load_optional(&dir.path().join("none")).unwrap(),
            AllowList::default()
        );
        assert!(AllowList::load_optional(dir.path()).is_err());
        std::fs::write(dir.path().join("a.txt"), "ff\n").unwrap();
        assert_eq!(
            AllowList::load_optional(&dir.path().join("a.txt")).unwrap(),
            AllowList(BTreeSet::from([0xff]))
        );
    }

    #[test]
    fn scan_walks_directories_and_skips_target() {
        let ws = tempfile::tempdir().unwrap();
        let corpus = tempfile::tempdir().unwrap();
        let shared = words(40, "w");
        std::fs::create_dir_all(ws.path().join("crates/a/src")).unwrap();
        std::fs::create_dir_all(ws.path().join("crates/a/target")).unwrap();
        std::fs::write(ws.path().join("crates/a/src/lib.rs"), &shared).unwrap();
        std::fs::write(ws.path().join("crates/a/target/gen.rs"), &shared).unwrap();
        std::fs::write(corpus.path().join("x.go"), &shared).unwrap();
        std::fs::write(corpus.path().join("x.md"), &shared).unwrap();
        let srcs = [PathBuf::from("crates")];
        let found = scan(ws.path(), &srcs, corpus.path(), 30, &AllowList::default()).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(
            (found[0].file.as_str(), found[0].corpus_file.as_str()),
            ("crates/a/src/lib.rs", "x.go")
        );

        assert!(
            scan(
                ws.path(),
                &srcs,
                &corpus.path().join("missing"),
                30,
                &AllowList::default()
            )
            .is_err()
        );
    }

    // req: CR-4
    #[test]
    fn scans_every_source_type_we_keep() {
        let ws = tempfile::tempdir().unwrap();
        let corpus = tempfile::tempdir().unwrap();
        let shared = words(40, "t");
        std::fs::create_dir_all(ws.path().join("src")).unwrap();
        for ext in ["rs", "go", "sh", "html", "js", "css", "proto"] {
            std::fs::write(ws.path().join(format!("src/f.{ext}")), &shared).unwrap();
        }
        std::fs::write(ws.path().join("src/f.md"), &shared).unwrap();
        std::fs::write(corpus.path().join("c.go"), &shared).unwrap();
        let srcs = [PathBuf::from("src")];
        let found = scan(ws.path(), &srcs, corpus.path(), 30, &AllowList::default()).unwrap();
        let mut files: Vec<&str> = found.iter().map(|m| m.file.as_str()).collect();
        files.sort_unstable();
        assert_eq!(
            files,
            [
                "src/f.css",
                "src/f.go",
                "src/f.html",
                "src/f.js",
                "src/f.proto",
                "src/f.rs",
                "src/f.sh"
            ]
        );
    }

    // req: CR-4
    #[test]
    fn a_missing_source_directory_is_an_error_naming_it() {
        let ws = tempfile::tempdir().unwrap();
        let corpus = tempfile::tempdir().unwrap();
        let srcs = [PathBuf::from("nope")];
        let err = scan(ws.path(), &srcs, corpus.path(), 30, &AllowList::default()).unwrap_err();
        assert!(format!("{err:#}").contains("nope"), "{err:#}");
    }

    // req: CR-4
    #[cfg(unix)]
    #[test]
    fn an_unreadable_directory_is_an_error() {
        use std::os::unix::fs::PermissionsExt;
        let ws = tempfile::tempdir().unwrap();
        let corpus = tempfile::tempdir().unwrap();
        let locked = ws.path().join("src/locked");
        std::fs::create_dir_all(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let srcs = [PathBuf::from("src")];
        let result = scan(ws.path(), &srcs, corpus.path(), 30, &AllowList::default());
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        // Fails when run as root (mode bits are ignored); the dev image runs as a user.
        let err = result.unwrap_err();
        assert!(format!("{err:#}").contains("locked"), "{err:#}");
    }
}
