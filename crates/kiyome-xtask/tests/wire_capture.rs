//! The recording proxy against loopback upstreams.

#![allow(clippy::unwrap_used)] // test-only crate

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::Path;
use std::thread::{self, JoinHandle};

use std::time::Duration;

use kiyome_xtask::wire_capture::{on_accept_error, serve, serve_with};

/// An upstream that echoes every connection until EOF, `n` connections in total.
fn echo_upstream(n: usize) -> (String, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let handle = thread::spawn(move || {
        let conns: Vec<_> = (0..n)
            .map(|_| {
                let (s, _) = listener.accept().unwrap();
                thread::spawn(move || {
                    std::io::copy(&mut &s, &mut &s).unwrap();
                    s.shutdown(Shutdown::Write).unwrap();
                })
            })
            .collect();
        for c in conns {
            c.join().unwrap();
        }
    });
    (addr, handle)
}

/// Starts the proxy for `max` connections; returns its address and the serve thread.
fn proxy(upstream: &str, out: &Path, max: usize) -> (String, JoinHandle<anyhow::Result<()>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let (upstream, out) = (upstream.to_owned(), out.to_owned());
    let handle = thread::spawn(move || serve(listener, &upstream, &out, Some(max)));
    (addr, handle)
}

/// Sends `payload`, half-closes and returns everything echoed back.
fn round_trip(addr: &str, payload: Vec<u8>) -> Vec<u8> {
    let mut stream = TcpStream::connect(addr).unwrap();
    let mut writer = stream.try_clone().unwrap();
    let sender = thread::spawn(move || {
        writer.write_all(&payload).unwrap();
        writer.shutdown(Shutdown::Write).unwrap();
    });
    let mut got = Vec::new();
    stream.read_to_end(&mut got).unwrap();
    sender.join().unwrap();
    got
}

fn xorshift(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x.to_le_bytes()[0]
        })
        .collect()
}

// req: DEV-006
#[test]
fn records_both_directions_byte_exact() {
    let dir = tempfile::tempdir().unwrap();
    let (up, up_thread) = echo_upstream(1);
    let (addr, proxy_thread) = proxy(&up, dir.path(), 1);
    let payload = xorshift(0x9E37_79B9_7F4A_7C15, 1 << 20);
    assert_eq!(round_trip(&addr, payload.clone()), payload);
    proxy_thread.join().unwrap().unwrap();
    up_thread.join().unwrap();
    assert_eq!(std::fs::read(dir.path().join("000.c2s")).unwrap(), payload);
    assert_eq!(std::fs::read(dir.path().join("000.s2c")).unwrap(), payload);
}

// req: DEV-006
#[test]
fn half_close_reaches_the_upstream() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let up = upstream.local_addr().unwrap().to_string();
    let up_thread = thread::spawn(move || {
        let (mut s, _) = upstream.accept().unwrap();
        let mut seen = Vec::new();
        s.read_to_end(&mut seen).unwrap(); // returns only if EOF was forwarded
        s.write_all(b"reply").unwrap();
        seen
    });
    let (addr, proxy_thread) = proxy(&up, dir.path(), 1);
    let mut client = TcpStream::connect(&addr).unwrap();
    client.write_all(b"hello").unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let mut got = Vec::new();
    client.read_to_end(&mut got).unwrap();
    assert_eq!(got, b"reply");
    assert_eq!(up_thread.join().unwrap(), b"hello");
    proxy_thread.join().unwrap().unwrap();
}

// req: DEV-006
#[test]
fn connections_are_numbered_in_accept_order() {
    let dir = tempfile::tempdir().unwrap();
    let (up, up_thread) = echo_upstream(3);
    let (addr, proxy_thread) = proxy(&up, dir.path(), 3);
    for k in 0..3u8 {
        assert_eq!(round_trip(&addr, vec![k; 4]), vec![k; 4]);
    }
    proxy_thread.join().unwrap().unwrap();
    up_thread.join().unwrap();
    for k in 0..3u8 {
        let c2s = dir.path().join(format!("{k:03}.c2s"));
        assert_eq!(std::fs::read(c2s).unwrap(), vec![k; 4]);
    }
}

// req: DEV-006
#[test]
fn concurrent_connections_do_not_mix() {
    let dir = tempfile::tempdir().unwrap();
    let (up, up_thread) = echo_upstream(8);
    let (addr, proxy_thread) = proxy(&up, dir.path(), 8);
    let clients: Vec<_> = (0..8u64)
        .map(|i| {
            let addr = addr.clone();
            thread::spawn(move || {
                let payload = xorshift(i + 1, 64 * 1024);
                assert_eq!(round_trip(&addr, payload.clone()), payload);
                payload
            })
        })
        .collect();
    let mut sent: Vec<_> = clients.into_iter().map(|c| c.join().unwrap()).collect();
    proxy_thread.join().unwrap().unwrap();
    up_thread.join().unwrap();
    let mut recorded = Vec::new();
    for k in 0..8 {
        let c2s = std::fs::read(dir.path().join(format!("{k:03}.c2s"))).unwrap();
        let s2c = std::fs::read(dir.path().join(format!("{k:03}.s2c"))).unwrap();
        assert_eq!(c2s, s2c);
        recorded.push(c2s);
    }
    sent.sort();
    recorded.sort();
    assert_eq!(sent, recorded);
}

// req: DEV-006
#[test]
fn non_empty_outdir_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("stale"), b"x").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let err = serve(listener, "127.0.0.1:1", dir.path(), Some(1)).unwrap_err();
    assert!(err.to_string().contains(&dir.path().display().to_string()));
}

// req: DEV-006
#[test]
fn unreachable_upstream_is_skipped_and_counted() {
    let dir = tempfile::tempdir().unwrap();
    let dead = TcpListener::bind("127.0.0.1:0").unwrap();
    let up = dead.local_addr().unwrap().to_string();
    drop(dead);
    let (addr, proxy_thread) = proxy(&up, dir.path(), 1);
    let mut got = Vec::new();
    TcpStream::connect(&addr)
        .unwrap()
        .read_to_end(&mut got)
        .unwrap();
    proxy_thread.join().unwrap().unwrap();
    assert_eq!(got, b"");
}

// req: DEV-006
#[test]
fn client_reset_ends_the_connection() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let up = upstream.local_addr().unwrap().to_string();
    let (release, hold) = std::sync::mpsc::channel::<()>();
    // Sends a greeting, then never closes until released.
    let up_thread = thread::spawn(move || {
        let (mut s, _) = upstream.accept().unwrap();
        s.write_all(b"hi").unwrap();
        let _ = hold.recv();
    });
    let (addr, proxy_thread) = proxy(&up, dir.path(), 1);
    let client = TcpStream::connect(&addr).unwrap();
    client.peek(&mut [0u8; 1]).unwrap(); // greeting arrived, left unread
    drop(client); // closing with unread data sends an RST
    let (done, finished) = std::sync::mpsc::channel();
    thread::spawn(move || done.send(proxy_thread.join().unwrap()));
    let served = finished.recv_timeout(std::time::Duration::from_secs(10));
    release.send(()).unwrap();
    up_thread.join().unwrap();
    served.expect("serve hung after a client reset").unwrap();
}

// req: DEV-006
#[test]
fn accept_errors_are_survived() {
    let dir = tempfile::tempdir().unwrap();
    let (up, up_thread) = echo_upstream(1);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap(); // accept fails with WouldBlock until a client arrives
    let addr = listener.local_addr().unwrap().to_string();
    let out = dir.path().to_owned();
    let proxy_thread = thread::spawn(move || serve(listener, &up, &out, Some(1)));
    thread::sleep(std::time::Duration::from_millis(20));
    assert_eq!(round_trip(&addr, b"ok".to_vec()), b"ok");
    proxy_thread.join().unwrap().unwrap();
    up_thread.join().unwrap();
}

// req: DEV-006
#[test]
fn backoff_doubles_up_to_a_second_then_gives_up() {
    let ms = |n| on_accept_error(n).map(|d| d.as_millis());
    assert_eq!(ms(1), Some(10));
    assert_eq!(ms(2), Some(20));
    assert_eq!(ms(8), Some(1000));
    assert_eq!(ms(99), Some(1000));
    assert_eq!(ms(100), None);
}

// req: DEV-006
#[test]
fn persistent_accept_failure_is_an_error() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap(); // no client: accept fails with WouldBlock
    let dir = tempfile::tempdir().unwrap();
    let policy = |n| (n < 3).then_some(Duration::ZERO);
    let err = serve_with(listener, "127.0.0.1:1", dir.path(), None, policy).unwrap_err();
    assert_eq!(err.to_string(), "accept failed 3 times in a row");
}

// req: DEV-006
#[test]
fn unwritable_recording_stops_accepting_without_hanging() {
    // A directory squatting on `000.c2s` makes File::create fail even for root. OUTDIR must be
    // empty when `serve` validates it, so the squatter goes in afterwards; if it landed before
    // validation `serve` returns Err and we retry. Ok therefore means the create-failure path ran.
    for _ in 0..50 {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("rec");
        let (addr, proxy_thread) = proxy("127.0.0.1:1", &out, 5);
        while !out.exists() {
            thread::sleep(Duration::from_millis(5));
        }
        thread::sleep(Duration::from_millis(50));
        std::fs::create_dir(out.join("000.c2s")).unwrap();
        let mut got = Vec::new();
        // EOF: the client was dropped, not left dangling
        TcpStream::connect(&addr)
            .unwrap()
            .read_to_end(&mut got)
            .unwrap();
        if proxy_thread.join().unwrap().is_ok() {
            assert_eq!(got, Vec::<u8>::new());
            return;
        }
    }
    panic!("squatter always landed before validation");
}
