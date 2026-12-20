//! The recorded Nomad wire corpus (`fixtures/wire/rpc/<version>/`), split
//! into msgpack messages (docs/protocol/rpc.md §1–§2, snapshot.md).

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use kiyome_codec::Value;

/// One captured msgpack message.
#[derive(Debug, Clone)]
pub struct Message {
    /// `"<Method> request"`, `"<Method> response"` or `"snapshot <type>"`.
    pub label: String,
    /// Where it came from, for failure messages.
    pub origin: String,
    /// The encoded message.
    pub bytes: Vec<u8>,
}

/// An error reading the corpus.
pub type Error = Box<dyn std::error::Error + Send + Sync>;

/// The repository's `fixtures/wire/rpc` directory.
#[must_use]
pub fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/wire/rpc")
}

fn yamux(
    mut buf: &[u8],
    c2s: bool,
    streams: &mut BTreeMap<(u32, bool), Vec<u8>>,
    opener: &mut BTreeMap<u32, bool>,
) -> Result<(), Error> {
    while !buf.is_empty() {
        let header: [u8; 12] = buf.get(..12).ok_or("truncated yamux header")?.try_into()?;
        let [_, kind, f0, f1, i0, i1, i2, i3, l0, l1, l2, l3] = header;
        let id = u32::from_be_bytes([i0, i1, i2, i3]);
        let len = usize::try_from(u32::from_be_bytes([l0, l1, l2, l3]))?;
        if u16::from_be_bytes([f0, f1]) & 1 != 0 && id != 0 {
            opener.entry(id).or_insert(c2s);
        }
        buf = buf.get(12..).unwrap_or_default();
        if kind == 0 {
            let payload = buf.get(..len).ok_or("truncated yamux frame")?;
            streams
                .entry((id, c2s))
                .or_default()
                .extend_from_slice(payload);
            buf = buf.get(len..).unwrap_or_default();
        }
    }
    Ok(())
}

/// RPC bodies of one recorded connection (headers are dropped; each body is
/// labelled with the method of the header before it).
///
/// # Errors
/// Fails on malformed framing or msgpack.
pub fn rpc_bodies(c2s: &[u8], s2c: &[u8], origin: &str) -> Result<Vec<Message>, Error> {
    let mut streams = BTreeMap::new();
    let mut opener = BTreeMap::new();
    yamux(
        c2s.get(1..).unwrap_or_default(),
        true,
        &mut streams,
        &mut opener,
    )?;
    yamux(s2c, false, &mut streams, &mut opener)?;
    let mut out = Vec::new();
    for ((id, c2s), data) in &streams {
        let request = opener.get(id) == Some(c2s);
        let mut body = if request {
            data.get(1..).unwrap_or_default()
        } else {
            data.as_slice()
        };
        let mut method = String::new();
        let mut index = 0;
        while !body.is_empty() {
            let (value, used) = kiyome_codec::from_slice_partial::<Value>(body)?;
            let bytes = body.get(..used).unwrap_or_default().to_vec();
            body = body.get(used..).unwrap_or_default();
            index += 1;
            if let Some(m) = value.get("ServiceMethod").and_then(Value::as_str) {
                m.clone_into(&mut method);
                continue;
            }
            let side = if request { "request" } else { "response" };
            out.push(Message {
                label: format!("{method} {side}"),
                origin: format!("{origin} stream {id} message {index}"),
                bytes,
            });
        }
    }
    Ok(out)
}

/// The `state.bin` of a snapshot archive (empty if it has none).
///
/// # Errors
/// Fails on unreadable archives.
pub fn snapshot_state_bin(archive: &[u8]) -> Result<Vec<u8>, Error> {
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(archive));
    let mut state = Vec::new();
    for entry in tar.entries()? {
        let mut entry = entry?;
        if entry.path()?.to_str() == Some("state.bin") {
            entry.read_to_end(&mut state)?;
        }
    }
    Ok(state)
}

/// Records of a snapshot archive, labelled `"snapshot <type>"`.
///
/// # Errors
/// Fails on unreadable archives or malformed msgpack.
pub fn snapshot_records(archive: &[u8], origin: &str) -> Result<Vec<Message>, Error> {
    let state = snapshot_state_bin(archive)?;
    let (_, used) = kiyome_codec::from_slice_partial::<Value>(&state)?;
    let mut rest = state.get(used..).unwrap_or_default();
    let mut out = Vec::new();
    while let Some((&kind, record)) = rest.split_first() {
        let (_, used) = kiyome_codec::from_slice_partial::<Value>(record)?;
        out.push(Message {
            label: format!("snapshot {kind}"),
            origin: format!("{origin} record {}", out.len()),
            bytes: record.get(..used).unwrap_or_default().to_vec(),
        });
        rest = record.get(used..).unwrap_or_default();
    }
    Ok(out)
}

/// Every message of every recorded version in the repository.
///
/// # Errors
/// Fails on unreadable or malformed recordings.
pub fn corpus() -> Result<Vec<Message>, Error> {
    corpus_in(&corpus_dir())
}

/// Every message of every version directory (`<dir>/<version>/conns/*.c2s`,
/// `.s2c`, `snapshot.snap`).
///
/// # Errors
/// Fails on unreadable or malformed recordings.
pub fn corpus_in(dir: &Path) -> Result<Vec<Message>, Error> {
    let mut out = Vec::new();
    let mut versions: Vec<PathBuf> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    versions.sort();
    for version in versions {
        let mut conns: Vec<PathBuf> = std::fs::read_dir(version.join("conns"))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        conns.sort();
        for path in conns
            .iter()
            .filter(|p| p.extension().is_some_and(|e| e == "c2s"))
        {
            let origin = path.display().to_string();
            out.extend(rpc_bodies(
                &std::fs::read(path)?,
                &std::fs::read(path.with_extension("s2c"))?,
                &origin,
            )?);
        }
        let snapshot = version.join("snapshot.snap");
        out.extend(snapshot_records(
            &std::fs::read(&snapshot)?,
            &snapshot.display().to_string(),
        )?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(kind: u8, flags: u16, id: u32, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![0, kind];
        f.extend(flags.to_be_bytes());
        f.extend(id.to_be_bytes());
        f.extend(u32::try_from(payload.len()).unwrap().to_be_bytes());
        f.extend(payload);
        f
    }

    fn map(entries: &[(&str, Value)]) -> Vec<u8> {
        let value = Value::Map(
            entries
                .iter()
                .map(|(k, v)| (Value::str(k), v.clone()))
                .collect(),
        );
        kiyome_codec::to_vec(&value).unwrap()
    }

    fn snapshot(state: &[u8]) -> Vec<u8> {
        let mut tar = tar::Builder::new(Vec::new());
        for (name, data) in [("meta.json", &b"{}"[..]), ("state.bin", state)] {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_cksum();
            tar.append_data(&mut header, name, data).unwrap();
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, &tar.into_inner().unwrap()).unwrap();
        gz.finish().unwrap()
    }

    #[test]
    fn the_recorded_corpus_splits() {
        let corpus = corpus().unwrap();
        assert!(corpus.iter().any(|m| m.label == "Node.Register request"));
        assert!(corpus.iter().any(|m| m.label == "snapshot 1"));
    }

    #[test]
    fn splits_yamux_rpc_streams() {
        let mut request = vec![1u8];
        request.extend(map(&[
            ("Seq", Value::Uint(1)),
            ("ServiceMethod", Value::str("Status.Ping")),
        ]));
        request.extend(map(&[("Region", Value::str("global"))]));
        let mut c2s = vec![6u8];
        c2s.extend(frame(1, 1, 1, &[]));
        c2s.extend(frame(0, 0, 1, &request));
        c2s.extend(frame(2, 0, 0, &[]));
        // A session ping carries SYN on stream 0; it opens no stream.
        c2s.extend(frame(2, 1, 0, &[]));
        let s2c = frame(0, 2, 1, &map(&[]));
        let bodies = rpc_bodies(&c2s, &s2c, "conn").unwrap();
        let labels: Vec<&str> = bodies.iter().map(|m| m.label.as_str()).collect();
        // The response stream carried no header here, so its method is unknown.
        assert_eq!(labels, [" response", "Status.Ping request"]);
        assert_eq!(bodies[1].origin, "conn stream 1 message 2");
    }

    #[test]
    fn reads_snapshots_and_version_directories() {
        let mut state = map(&[]);
        state.push(2);
        state.extend(map(&[("Key", Value::str("jobs"))]));
        let records = snapshot_records(&snapshot(&state), "s").unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].label, "snapshot 2");

        let dir = std::env::temp_dir().join(format!("kiyome-wire-{}", std::process::id()));
        let conns = dir.join("v1/conns");
        std::fs::create_dir_all(&conns).unwrap();
        std::fs::write(conns.join("000.c2s"), [6u8]).unwrap();
        std::fs::write(conns.join("000.s2c"), []).unwrap();
        std::fs::write(conns.join("README"), "ignored").unwrap();
        std::fs::write(dir.join("v1/snapshot.snap"), snapshot(&state)).unwrap();
        assert_eq!(corpus_in(&dir).unwrap().len(), 1);
        std::fs::write(conns.join("000.c2s"), [6u8, 0, 0]).unwrap();
        assert!(corpus_in(&dir).is_err());
        std::fs::write(conns.join("000.c2s"), [6u8]).unwrap();
        std::fs::write(dir.join("v1/snapshot.snap"), b"not gzip").unwrap();
        assert!(corpus_in(&dir).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(corpus_in(&dir).is_err());
    }

    #[test]
    fn malformed_framing_is_an_error() {
        assert!(rpc_bodies(&[6, 0, 0], &[], "x").is_err());
        assert!(rpc_bodies(&[6], &[0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 5, 1], "x").is_err());
        assert!(rpc_bodies(&[6], &frame(0, 0, 1, &[0xc1]), "x").is_err());
        assert!(snapshot_records(b"not gzip", "x").is_err());
    }
}
