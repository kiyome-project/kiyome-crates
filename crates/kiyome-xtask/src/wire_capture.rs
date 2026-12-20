//! `wire-capture`: a recording TCP proxy. Connection `k` (accept order) is written byte-exactly
//! to `OUTDIR/{k:03}.c2s` and `OUTDIR/{k:03}.s2c`; half-close is forwarded.

use std::fs::File;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::Path;
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, bail};

/// Accepts on `listener` and proxies each connection to `upstream`, recording into `out`.
/// Returns after `max` connections have finished (never, without `max`).
///
/// # Errors
/// `out` is not an empty directory, creating a recording fails, or accepting keeps failing.
pub fn serve(listener: TcpListener, upstream: &str, out: &Path, max: Option<usize>) -> Result<()> {
    serve_with(listener, upstream, out, max, on_accept_error)
}

/// Backoff before retrying after `consecutive` accept failures in a row; `None` gives up.
fn on_accept_error(consecutive: u32) -> Option<Duration> {
    (consecutive < 100).then(|| {
        Duration::from_millis(10u64 << consecutive.saturating_sub(1).min(7))
            .min(Duration::from_secs(1))
    })
}

fn serve_with(
    listener: TcpListener,
    upstream: &str,
    out: &Path,
    max: Option<usize>,
    policy: fn(u32) -> Option<Duration>,
) -> Result<()> {
    std::fs::create_dir_all(out).with_context(|| format!("create {}", out.display()))?;
    if std::fs::read_dir(out)?.next().is_some() {
        bail!("output directory {} is not empty", out.display());
    }
    // Scoped threads join on exit and propagate panics.
    let served = thread::scope(|scope| -> Result<()> {
        let (mut k, mut failures) = (0, 0);
        while k < max.unwrap_or(usize::MAX) {
            let accepted = listener.accept();
            let Ok((client, _)) = accepted else {
                failures += 1;
                let e = accepted.err();
                let _ = writeln!(std::io::stderr(), "wire-capture: accept: {e:?}");
                let Some(pause) = policy(failures) else {
                    bail!("accept failed {failures} times in a row");
                };
                thread::sleep(pause);
                continue;
            };
            failures = 0;
            // A socket that cannot be made blocking is dropped; the proxy lives on.
            if let Err(e) = client.set_nonblocking(false) {
                let _ = writeln!(std::io::stderr(), "wire-capture: dropping connection: {e}");
                continue;
            }
            let c2s = File::create(out.join(format!("{k:03}.c2s")))?;
            let s2c = File::create(out.join(format!("{k:03}.s2c")))?;
            scope.spawn(move || {
                if let Err(e) = proxy(&client, upstream, c2s, s2c) {
                    let _ = writeln!(std::io::stderr(), "wire-capture: connection {k:03}: {e:#}");
                }
            });
            k += 1;
        }
        Ok(())
    });
    drop(listener);
    served
}

fn proxy(client: &TcpStream, upstream: &str, c2s: File, s2c: File) -> Result<()> {
    let server = TcpStream::connect(upstream).with_context(|| format!("connect {upstream}"))?;
    let (client_r, client_w) = (client.try_clone()?, client.try_clone()?);
    let (server_r, server_w) = (server.try_clone()?, server);
    let mut up = Ok(());
    let down = thread::scope(|scope| {
        scope.spawn(|| up = pump(client_r, server_w, c2s));
        pump(server_r, client_w, s2c)
    });
    up.and(down)
}

/// Copies `from` to `to` and `log`; at EOF half-closes `to`, on error closes both so the sibling ends.
fn pump(mut from: TcpStream, mut to: TcpStream, log: File) -> Result<()> {
    let copied = copy(&mut from, &mut to, log);
    if copied.is_err() {
        let _ = from.shutdown(Shutdown::Both);
        let _ = to.shutdown(Shutdown::Both);
    }
    copied
}

fn copy(from: &mut TcpStream, to: &mut TcpStream, mut log: File) -> Result<()> {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = from.read(&mut buf)?;
        if n == 0 {
            // The peer may already be gone; EOF forwarding is best effort.
            let _ = to.shutdown(Shutdown::Write);
            return Ok(());
        }
        let chunk = buf.get(..n).unwrap_or_default();
        log.write_all(chunk)?;
        to.write_all(chunk)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_up_to_a_second_then_gives_up() {
        let ms = |n| on_accept_error(n).map(|d| d.as_millis());
        assert_eq!(ms(1), Some(10));
        assert_eq!(ms(2), Some(20));
        assert_eq!(ms(8), Some(1000));
        assert_eq!(ms(99), Some(1000));
        assert_eq!(ms(100), None);
    }

    #[test]
    fn persistent_accept_failure_is_an_error() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap(); // no client: accept fails with WouldBlock
        let dir = tempfile::tempdir().unwrap();
        let none = |n| (n < 3).then_some(Duration::ZERO);
        let err = serve_with(listener, "127.0.0.1:1", dir.path(), None, none).unwrap_err();
        assert_eq!(err.to_string(), "accept failed 3 times in a row");
    }
}
