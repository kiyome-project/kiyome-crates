//! The recorded Nomad and Consul wire corpora (`fixtures/wire/rpc/<version>/`),
//! split into msgpack messages (docs/protocol/rpc.md §1–§2, §6, snapshot.md).
//! `consul-*` directories are read with [`consul_connection`], the others as Nomad.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use kiyome_codec::Value;

/// One captured msgpack message.
#[derive(Debug, Clone, PartialEq, Eq)]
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
/// labelled with the method of the header before it). A response whose header
/// has a non-empty `Error` is labelled `"{method} error"`; its body is an
/// empty map, not the reply struct.
///
/// # Errors
/// Fails on malformed framing or msgpack.
pub fn rpc_bodies(c2s: &[u8], s2c: &[u8], origin: &str) -> Result<Vec<Message>, Error> {
    rpc_streams(c2s, s2c, origin, true)
}

/// Nomad opens each request stream with a stream-type byte; Consul does not.
fn rpc_streams(
    c2s: &[u8],
    s2c: &[u8],
    origin: &str,
    stream_type_byte: bool,
) -> Result<Vec<Message>, Error> {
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
        let mut body = if request && stream_type_byte {
            data.get(1..).unwrap_or_default()
        } else {
            data.as_slice()
        };
        let mut method = String::new();
        let mut failed = false;
        let mut index = 0;
        while !body.is_empty() {
            let (value, used) = kiyome_codec::from_slice_partial::<Value>(body)?;
            let bytes = body.get(..used).unwrap_or_default().to_vec();
            body = body.get(used..).unwrap_or_default();
            index += 1;
            if let Some(m) = value.get("ServiceMethod").and_then(Value::as_str) {
                m.clone_into(&mut method);
                failed = !request
                    && value
                        .get("Error")
                        .and_then(Value::as_str)
                        .is_some_and(|e| !e.is_empty());
                continue;
            }
            let side = match (request, failed) {
                (true, _) => "request",
                (false, false) => "response",
                (false, true) => "error",
            };
            out.push(Message {
                label: format!("{method} {side}"),
                origin: format!("{origin} stream {id} message {index}"),
                bytes,
            });
        }
    }
    Ok(out)
}

/// A recorded Consul connection (docs/protocol/rpc.md §2, §6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Connection {
    /// `0x04`: the bodies of the yamux-multiplexed msgpack-RPC streams.
    Rpc(Vec<Message>),
    /// `0x05`: a snapshot save.
    Snapshot {
        /// The request header map.
        request: Vec<u8>,
        /// The response header map.
        response: Vec<u8>,
        /// The streamed archive after the response header.
        archive: Vec<u8>,
    },
}

impl Connection {
    /// The RPC messages of a `0x04` connection.
    ///
    /// # Errors
    /// Fails if this is a snapshot connection.
    pub fn into_rpc(self) -> Result<Vec<Message>, Error> {
        match self {
            Self::Rpc(messages) => Ok(messages),
            Self::Snapshot { .. } => Err("not an RPC connection".into()),
        }
    }
}

/// Reads one Consul connection by its type byte.
///
/// # Errors
/// Fails on an unknown type byte, malformed framing or malformed msgpack.
pub fn consul_connection(c2s: &[u8], s2c: &[u8], origin: &str) -> Result<Connection, Error> {
    match c2s.first() {
        Some(4) => Ok(Connection::Rpc(rpc_streams(c2s, s2c, origin, false)?)),
        Some(5) => {
            let rest = c2s.get(1..).unwrap_or_default();
            let (_, used) = kiyome_codec::from_slice_partial::<Value>(rest)?;
            let (_, used_resp) = kiyome_codec::from_slice_partial::<Value>(s2c)?;
            Ok(Connection::Snapshot {
                request: rest.get(..used).unwrap_or_default().to_vec(),
                response: s2c.get(..used_resp).unwrap_or_default().to_vec(),
                archive: s2c.get(used_resp..).unwrap_or_default().to_vec(),
            })
        }
        other => Err(format!("{origin}: unknown Consul connection type {other:?}").into()),
    }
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
        let is_consul = version
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with("consul-"));
        let mut conns: Vec<PathBuf> = std::fs::read_dir(version.join("conns"))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        conns.sort();
        for path in conns
            .iter()
            .filter(|p| p.extension().is_some_and(|e| e == "c2s"))
        {
            let origin = path.display().to_string();
            let (c2s, s2c) = (
                std::fs::read(path)?,
                std::fs::read(path.with_extension("s2c"))?,
            );
            if is_consul {
                // A 0x05 snapshot connection's archive is read via snapshot.snap below.
                if let Connection::Rpc(messages) = consul_connection(&c2s, &s2c, &origin)? {
                    out.extend(messages);
                }
            } else {
                out.extend(rpc_bodies(&c2s, &s2c, &origin)?);
            }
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

    // req: WIRE-007
    #[test]
    fn error_reply_is_labelled_error() {
        let labels = |error: &str| {
            let mut s2c = Vec::new();
            let mut payload = map(&[
                ("ServiceMethod", Value::str("X.Y")),
                ("Error", Value::str(error)),
            ]);
            payload.extend(map(&[]));
            s2c.extend(frame(0, 2, 1, &payload));
            let c2s = [6u8];
            let out = rpc_bodies(&c2s, &s2c, "conn").unwrap();
            out.into_iter().map(|m| m.label).collect::<Vec<_>>()
        };
        assert_eq!(labels("boom"), ["X.Y error"]);
        assert_eq!(labels(""), ["X.Y response"]);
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

    fn consul(name: &str) -> Vec<u8> {
        std::fs::read(consul_dir().join("consul-2.1.1").join(name)).unwrap()
    }

    fn consul_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/wire/consul-rpc")
    }

    fn is_snapshot(m: &Message) -> bool {
        m.label.starts_with("snapshot")
    }

    #[test]
    fn the_default_corpus_is_nomad_only() {
        let all = corpus().unwrap();
        assert_ne!(all.len(), 0);
        assert!(all.iter().all(|m| !m.origin.contains("consul-")));
    }

    #[test]
    fn consul_multiplexed_connection_has_43_messages() {
        let (c2s, s2c) = (consul("conns/000.c2s"), consul("conns/000.s2c"));
        let conn = consul_connection(&c2s, &s2c, "000").unwrap();
        let m = conn.clone().into_rpc().unwrap();
        let count = |f: fn(&str) -> bool| m.iter().filter(|m| f(&m.label)).count();
        assert_eq!(m.len(), 43);
        assert_eq!(count(|l| l.ends_with(" request")), 22);
        assert_eq!(count(|l| l.starts_with(' ')), 0);
        let empty = consul_connection(&[4], &[], "x").unwrap();
        assert_eq!(empty, Connection::Rpc(Vec::new()));
        let snap = consul_connection(&consul("conns/001.c2s"), &consul("conns/001.s2c"), "x");
        assert!(snap.unwrap().into_rpc().is_err());
    }

    #[test]
    fn consul_snapshot_connection_splits_header_response_and_archive() {
        let (c2s, s2c) = (consul("conns/001.c2s"), consul("conns/001.s2c"));
        let conn = consul_connection(&c2s, &s2c, "001").unwrap();
        let snap = consul("snapshot.snap");
        let expected = Connection::Snapshot {
            request: c2s[1..].to_vec(),
            response: s2c[..104].to_vec(),
            archive: snap.clone(),
        };
        assert_eq!(conn, expected);
        assert_eq!(snapshot_records(&snap, "001").unwrap().len(), 42);
    }

    #[test]
    fn consul_directory_yields_all_bodies_and_records() {
        let all = corpus_in(&consul_dir()).unwrap();
        assert_eq!(all.iter().filter(|m| !is_snapshot(m)).count(), 43);
        assert_eq!(all.iter().filter(|m| is_snapshot(m)).count(), 42);
    }

    // The Consul capture round-trips byte-identically: the Value decoder
    // keeps cc-cf as unsigned, so both encoders reproduce the unsigned forms.
    #[test]
    fn consul_capture_round_trips_byte_identically() {
        let mut all: Vec<Message> = corpus_in(&consul_dir()).unwrap();
        assert_eq!(all.iter().filter(|m| !is_snapshot(m)).count(), 43);
        assert_eq!(all.iter().filter(|m| is_snapshot(m)).count(), 42);
        let snap = consul("snapshot.snap");
        let state = snapshot_state_bin(&snap).unwrap();
        let (_, used) = kiyome_codec::from_slice_partial::<Value>(&state).unwrap();
        // snapshot.md §4: the header is a map starting with LastIndex.
        assert_eq!(state[..2], [0x81, 0xa9]);
        assert_eq!(&state[2..11], b"LastIndex");
        let header = Message {
            label: "snapshot header".into(),
            origin: "state.bin".into(),
            bytes: state[..used].to_vec(),
        };
        all.push(header);
        for m in &all {
            let v: Value = kiyome_codec::from_slice(&m.bytes).unwrap();
            for opts in [
                kiyome_codec::Options::default(),
                kiyome_codec::Options::consul(),
            ] {
                assert_eq!(
                    kiyome_codec::to_vec_with(&v, opts).unwrap(),
                    m.bytes,
                    "{}",
                    m.origin
                );
            }
        }
    }

    #[test]
    fn consul_connection_errors() {
        assert!(consul_connection(&[], &[], "x").is_err());
        assert!(consul_connection(&[9], &[], "x").is_err());
        assert!(consul_connection(&[5, 0xc1], &[], "x").is_err());
        assert!(consul_connection(&[5, 0x80], &[0xc1], "x").is_err());
        assert!(consul_connection(&[4, 0, 0], &[], "x").is_err());
    }

    #[test]
    fn malformed_framing_is_an_error() {
        assert!(rpc_bodies(&[6, 0, 0], &[], "x").is_err());
        assert!(rpc_bodies(&[6], &[0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 5, 1], "x").is_err());
        assert!(rpc_bodies(&[6], &frame(0, 0, 1, &[0xc1]), "x").is_err());
        assert!(snapshot_records(b"not gzip", "x").is_err());
    }
}
