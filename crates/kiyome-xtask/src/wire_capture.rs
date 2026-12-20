//! `wire-capture`: a recording TCP proxy. Connection `k` (accept order) is written byte-exactly
//! to `OUTDIR/{k:03}.c2s` and `OUTDIR/{k:03}.s2c`; half-close is forwarded.

use std::fs::File;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::Path;
use std::thread;

use anyhow::{Context, Result, bail};

/// Accepts on `listener` and proxies each connection to `upstream`, recording into `out`.
/// Returns after `max` connections have finished (never, without `max`).
///
/// # Errors
/// `out` is not an empty directory, or accepting or creating a recording fails.
pub fn serve(listener: TcpListener, upstream: &str, out: &Path, max: Option<usize>) -> Result<()> {
    std::fs::create_dir_all(out).with_context(|| format!("create {}", out.display()))?;
    if std::fs::read_dir(out)?.next().is_some() {
        bail!("output directory {} is not empty", out.display());
    }
    // Scoped threads join on exit and propagate panics.
    let served = thread::scope(|scope| -> Result<()> {
        for k in 0..max.unwrap_or(usize::MAX) {
            let (client, _) = listener.accept()?;
            let c2s = File::create(out.join(format!("{k:03}.c2s")))?;
            let s2c = File::create(out.join(format!("{k:03}.s2c")))?;
            scope.spawn(move || {
                if let Err(e) = proxy(&client, upstream, c2s, s2c) {
                    let _ = writeln!(std::io::stderr(), "wire-capture: connection {k:03}: {e:#}");
                }
            });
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
    thread::scope(|scope| {
        let up = scope.spawn(|| pump(client_r, server_w, c2s));
        let down = pump(server_r, client_w, s2c);
        up.join()
            .unwrap_or_else(|p| std::panic::resume_unwind(p))
            .and(down)
    })
}

/// Copies `from` to `to` and `log`; at EOF half-closes `to`.
fn pump(mut from: TcpStream, mut to: TcpStream, mut log: File) -> Result<()> {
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
