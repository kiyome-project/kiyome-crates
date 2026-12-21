//! The keyring, AES-GCM sealing and the keyring file (unsu `docs/protocol/gossip.md` §8.5,
//! `config.md` §9.6).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only crate

use std::os::unix::fs::PermissionsExt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use kiyome_gossip::keyring::{
    KeyError, Keyring, KeyringError, KeyringFileError, OpenError, SecretKey, overhead,
    read_keyring_file, write_keyring_file,
};

/// The `config.md` §9.6 test key: base64 of this fixed text. Not a secret.
const TEST_KEY: &[u8; 32] = b"unsu-test-key-not-a-secret-00001";

/// A key of `len` bytes drawn at run time; no key material is committed.
fn random_key(len: usize) -> SecretKey {
    let mut bytes = vec![0u8; len];
    getrandom::fill(&mut bytes).unwrap();
    SecretKey::try_from(bytes).unwrap()
}

fn ring(keys: &[&SecretKey]) -> Keyring {
    let (primary, rest) = keys.split_first().unwrap();
    Keyring::new(
        rest.iter().map(|k| (*k).clone()).collect(),
        (*primary).clone(),
    )
}

fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn fixture(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/data/consul-2.1.1/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    unhex(&std::fs::read_to_string(path).unwrap())
}

// req: WIRE-006
#[test]
fn seal_open_round_trips_for_each_key_size_and_version() {
    // gossip.md §8.5: keys of 16, 24 or 32 bytes pick AES-128, 192 or 256; versions 0 and 1.
    for len in [16, 24, 32] {
        let ring = ring(&[&random_key(len)]);
        for version in [0, 1] {
            for msg in [&b""[..], b"x", &[7u8; 16], &[9u8; 1400]] {
                let sealed = ring.seal(version, msg, b"label").unwrap();
                assert_eq!(sealed[0], version, "§8.5 layout starts with the version");
                assert_eq!(ring.open(&sealed, b"label").unwrap(), msg);
            }
        }
    }
}

// req: WIRE-006
#[test]
fn version_one_adds_twenty_nine_bytes() {
    // gossip.md §8.5: [version 1][nonce 12][ciphertext][tag 16], no padding.
    let ring = ring(&[&random_key(32)]);
    for len in [0, 1, 15, 16, 17, 1000] {
        let sealed = ring.seal(1, &vec![0u8; len], b"").unwrap();
        assert_eq!(sealed.len(), len + overhead(1));
    }
    assert_eq!(overhead(1), 29);
    assert_eq!(overhead(0), 45);
}

// req: WIRE-006
#[test]
fn version_zero_pads_to_the_block_size() {
    // gossip.md §8.5: version 0 pads with PKCS#7 to 16 bytes, so a full block is added at 16.
    let ring = ring(&[&random_key(16)]);
    for len in 0..=48 {
        let sealed = ring.seal(0, &vec![0xAA; len], b"").unwrap();
        assert_eq!(
            sealed.len(),
            1 + 12 + 16 * (len + 1).div_ceil(16) + 16,
            "len {len}"
        );
        assert!(sealed.len() <= len + overhead(0));
    }
}

// req: WIRE-006
#[test]
fn aad_is_bound() {
    // gossip.md §8.5: the label (datagrams) or header plus label (streams) is additional data.
    let ring = ring(&[&random_key(32)]);
    for version in [0, 1] {
        let sealed = ring.seal(version, b"ping", b"aad").unwrap();
        assert_eq!(ring.open(&sealed, b"other"), Err(OpenError::NoKeyOpened));
        assert_eq!(ring.open(&sealed, b""), Err(OpenError::NoKeyOpened));
    }
}

// req: SEC-002
#[test]
fn two_seals_of_one_message_differ() {
    // M4b-Q6: a fresh 12-byte nonce from the OS CSPRNG for every seal.
    let ring = ring(&[&random_key(32)]);
    let a = ring.seal(1, b"same", b"").unwrap();
    let b = ring.seal(1, b"same", b"").unwrap();
    assert_ne!(a[1..13], b[1..13], "nonces differ");
    assert_ne!(a, b);
}

// req: WIRE-006
#[test]
fn keys_are_tried_in_order() {
    // gossip.md §8.5: keys are tried in keyring order until one opens the message.
    let (k1, k2) = (random_key(16), random_key(32));
    let sealed = ring(&[&k1]).seal(1, b"hello", b"").unwrap();
    let both = ring(&[&k2, &k1]);
    assert_eq!(both.primary(), Some(&k2));
    assert_eq!(both.open(&sealed, b"").unwrap(), b"hello");
    // The primary seals.
    let by_k2 = both.seal(1, b"again", b"").unwrap();
    assert_eq!(ring(&[&k2]).open(&by_k2, b"").unwrap(), b"again");
    assert_eq!(ring(&[&k1]).open(&by_k2, b""), Err(OpenError::NoKeyOpened));
}

// req: WIRE-006
#[test]
fn malformed_sealed_bytes_are_typed_errors() {
    let ring = ring(&[&random_key(16)]);
    // gossip.md §8.5: at least version, nonce and tag.
    assert_eq!(ring.open(&[1u8; 28], b""), Err(OpenError::TooShort));
    assert_eq!(ring.open(&[], b""), Err(OpenError::TooShort));
    // gossip.md §8.5: a receiver accepts versions 0 and 1 only.
    let mut sealed = ring.seal(1, b"x", b"").unwrap();
    sealed[0] = 2;
    assert_eq!(ring.open(&sealed, b""), Err(OpenError::UnknownVersion(2)));
    assert!(ring.seal(2, b"x", b"").is_err());
    // An empty keyring neither seals nor opens.
    let empty = Keyring::default();
    assert_eq!(empty.primary(), None);
    assert!(empty.seal(1, b"x", b"").is_err());
    let sealed = ring.seal(1, b"x", b"").unwrap();
    assert_eq!(empty.open(&sealed, b""), Err(OpenError::NoKeyOpened));
    // gossip.md §8.5 (obs): the text of the `err` reply.
    assert_eq!(
        OpenError::NoKeyOpened.to_string(),
        "no installed keys could decrypt the message"
    );
}

// req: SEC-002
#[test]
fn keyring_add_use_remove_follow_the_rules() {
    let (k1, k2, k3) = (random_key(32), random_key(32), random_key(16));

    // gossip.md §8.5: add makes a key primary only when the keyring was empty.
    let mut ring = Keyring::default();
    ring.add(k1.clone());
    assert_eq!(ring.primary(), Some(&k1));
    ring.add(k2.clone());
    assert_eq!(ring.keys(), [k1.clone(), k2.clone()]);
    // Add appends only a key that is not yet present.
    ring.add(k2.clone());
    ring.add(k1.clone());
    assert_eq!(ring.keys(), [k1.clone(), k2.clone()]);

    // Use moves a present key to the front and fails when it is absent.
    ring.use_key(&k2).unwrap();
    assert_eq!(ring.keys(), [k2.clone(), k1.clone()]);
    assert_eq!(ring.use_key(&k3), Err(KeyringError::NotFound));
    assert_eq!(ring.keys(), [k2.clone(), k1.clone()]);

    // Remove refuses the primary and ignores an unknown key.
    assert_eq!(ring.remove(&k2), Err(KeyringError::RemovePrimary));
    ring.remove(&k3).unwrap();
    assert_eq!(ring.keys(), [k2.clone(), k1.clone()]);
    ring.remove(&k1).unwrap();
    assert_eq!(ring.keys(), std::slice::from_ref(&k2));

    // When both a key and a keyring are given, the key is added and made primary.
    let ring = Keyring::new(vec![k1.clone(), k2.clone()], k3.clone());
    assert_eq!(ring.keys(), [k3.clone(), k1.clone(), k2.clone()]);
    let ring = Keyring::new(vec![k1.clone(), k2.clone(), k1.clone()], k2.clone());
    assert_eq!(ring.keys(), [k2, k1]);
}

// req: SEC-002
#[test]
fn key_lengths_other_than_16_24_32_are_refused() {
    // gossip.md §8.5: a key must be 16, 24 or 32 bytes.
    for len in [0, 1, 15, 17, 23, 25, 31, 33, 64] {
        assert_eq!(
            SecretKey::try_from(vec![0u8; len]).err(),
            Some(KeyError::Length(len))
        );
        assert_eq!(
            SecretKey::from_base64(&STANDARD.encode(vec![0u8; len])).err(),
            Some(KeyError::Length(len))
        );
    }
    for len in [16, 24, 32] {
        assert!(SecretKey::try_from(vec![0u8; len]).is_ok());
    }
    assert_eq!(
        SecretKey::from_base64("not base64!").err(),
        Some(KeyError::Base64)
    );
    // gossip.md §8.5 (config key): one standard-base64 key.
    let key = SecretKey::from_base64(&STANDARD.encode(TEST_KEY)).unwrap();
    assert_eq!(key, SecretKey::try_from(TEST_KEY.to_vec()).unwrap());
}

// req: SEC-004
#[test]
fn secret_key_debug_is_redacted() {
    let key = SecretKey::try_from(TEST_KEY.to_vec()).unwrap();
    let b64 = STANDARD.encode(TEST_KEY);
    let shown = format!("{key:?}");
    assert_eq!(shown, "SecretKey(<redacted>)");
    let ring_shown = format!("{:?} {:#?}", ring(&[&key]), ring(&[&key]));
    for text in [&shown, &ring_shown] {
        assert!(!text.contains("unsu-test-key"));
        assert!(!text.contains(&b64));
        assert!(!text.contains("117, 110, 115, 117"), "no key bytes");
    }
    // No error carries key material either.
    let err = SecretKey::from_base64(&format!("{b64}!")).unwrap_err();
    assert!(!format!("{err} {err:?}").contains(&b64[..8]));
}

// req: SEC-004
#[test]
fn keyring_file_round_trips_and_is_owner_only() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("local.keyring");
    let (k1, k2) = (
        SecretKey::try_from(TEST_KEY.to_vec()).unwrap(),
        random_key(16),
    );
    let ring = ring(&[&k2, &k1]);

    // A stale temporary file from a crash, world-readable, must not leak its mode.
    let tmp = dir.path().join("local.keyring.tmp");
    std::fs::write(&tmp, "stale").unwrap();
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).unwrap();

    write_keyring_file(&path, &ring).unwrap();
    // gossip.md §8.5, config.md §9.6: mode 600.
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert!(!tmp.exists(), "written through <path>.tmp and a rename");

    // gossip.md §8.5: a JSON array of standard-base64 keys, primary first, two-space indent;
    // config.md §9.6: no trailing newline.
    let text = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = text.split('\n').collect();
    assert_eq!(lines.len(), 4, "{text:?}");
    assert_eq!(lines[0], "[");
    let first = lines[1].strip_prefix("  \"").unwrap().strip_suffix("\",");
    assert_eq!(SecretKey::from_base64(first.unwrap()).unwrap(), k2);
    assert_eq!(lines[2], format!("  \"{}\"", STANDARD.encode(TEST_KEY)));
    assert_eq!(lines[3], "]");

    let back = read_keyring_file(&path).unwrap();
    assert_eq!(back.keys(), ring.keys());
    assert_eq!(back.primary(), Some(&k2));

    // Rewriting an existing file keeps it owner-only.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    write_keyring_file(&path, &ring).unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

// req: SEC-004
#[test]
fn keyring_file_write_failures_leave_no_temporary_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("local.keyring");
    let tmp = dir.path().join("local.keyring.tmp");

    // An empty ring is refused: read_keyring_file would refuse `[]` (gossip.md §8.5).
    let err = write_keyring_file(&path, &Keyring::default()).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(!path.exists() && !tmp.exists());

    // A stale temporary file from a crash, unreadable and of another mode, does not block a
    // write; the written file is owner-only.
    std::fs::write(&tmp, "stale").unwrap();
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o000)).unwrap();
    let one = ring(&[&random_key(16)]);
    write_keyring_file(&path, &one).unwrap();
    assert_eq!(read_keyring_file(&path).unwrap().keys(), one.keys());
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert!(!tmp.exists());
    std::fs::remove_file(&path).unwrap();

    // The rename fails onto a non-empty directory; the temporary file is removed.
    std::fs::create_dir(&path).unwrap();
    std::fs::write(path.join("x"), "").unwrap();
    assert!(write_keyring_file(&path, &ring(&[&random_key(16)])).is_err());
    assert!(!tmp.exists(), "<path>.tmp is removed after a failed rename");
}

// req: SEC-004
#[test]
fn keyring_file_with_bad_base64_is_an_error_without_the_text() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("k");
    let good = STANDARD.encode(TEST_KEY);
    let secretish = "c2VjcmV0LWJ1dC1icm9rZW4h!!";

    std::fs::write(&path, format!("[\"{good}\", \"{secretish}\"]")).unwrap();
    let err = read_keyring_file(&path).unwrap_err();
    assert!(matches!(
        err,
        KeyringFileError::Key {
            index: 1,
            source: KeyError::Base64
        }
    ));
    let shown = format!("{err} {err:?}");
    assert!(!shown.contains("c2VjcmV0"), "{shown}");
    assert!(!shown.contains(&good[..8]), "{shown}");

    // A JSON error must not echo the file either: a bare string is not an array.
    std::fs::write(&path, format!("\"{good}\"")).unwrap();
    let err = read_keyring_file(&path).unwrap_err();
    assert!(matches!(err, KeyringFileError::Json { .. }));
    assert!(!format!("{err} {err:?}").contains(&good[..8]));

    // gossip.md §8.5: a keyring built from a key list needs a primary key.
    std::fs::write(&path, "[]").unwrap();
    assert!(matches!(
        read_keyring_file(&path).unwrap_err(),
        KeyringFileError::Empty
    ));
    // A key of the wrong length.
    std::fs::write(&path, format!("[\"{}\"]", STANDARD.encode([1u8; 20]))).unwrap();
    assert!(matches!(
        read_keyring_file(&path).unwrap_err(),
        KeyringFileError::Key {
            index: 0,
            source: KeyError::Length(20)
        }
    ));
    assert!(matches!(
        read_keyring_file(&dir.path().join("missing")).unwrap_err(),
        KeyringFileError::Io(_)
    ));
}

// req: WIRE-006
#[test]
#[ignore = "waits for gossip.md Task 1 captures"]
fn opens_the_captured_encrypted_ping() {
    // gossip.md §8.5 datagrams: the sealed bytes are the whole packet, AAD is the (empty) label.
    let ring = ring(&[&SecretKey::try_from(TEST_KEY.to_vec()).unwrap()]);
    let sealed = fixture("encrypted-ping-ack.hex");
    let plain = fixture("encrypted-ping-ack.plain.hex");
    assert_eq!(sealed[0], 1, "§8.5: a sender uses version 1");
    assert_eq!(ring.open(&sealed, b"").unwrap(), plain);
    assert_eq!(sealed.len(), plain.len() + overhead(1));
}

// req: WIRE-006
#[test]
#[ignore = "waits for gossip.md Task 1 captures"]
fn opens_the_captured_encrypted_stream() {
    // gossip.md §8.5 streams: [10][length u32 BE][sealed], AAD is the five header bytes and
    // the (empty) label.
    let ring = ring(&[&SecretKey::try_from(TEST_KEY.to_vec()).unwrap()]);
    let stream = fixture("encrypted-pushpull-response.hex");
    let plain = fixture("encrypted-pushpull-response.plain.hex");
    let (header, sealed) = stream.split_at(5);
    assert_eq!(header[0], 10);
    let len = u32::from_be_bytes(header[1..5].try_into().unwrap());
    assert_eq!(usize::try_from(len).unwrap(), sealed.len());
    assert_eq!(ring.open(sealed, header).unwrap(), plain);
    assert_eq!(
        ring.open(sealed, b"").unwrap_err(),
        OpenError::NoKeyOpened,
        "the header is bound"
    );
}
