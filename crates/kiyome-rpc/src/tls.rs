//! The TLS paths of dispatch: the upgrade byte, then an inner byte, and native TLS routed by the
//! negotiated ALPN name (ADR-0015, unsu `docs/protocol/rpc.md` §8.4).

use std::fmt::Debug;
use std::sync::Arc;

use rustls::ServerConfig;
use rustls::server::ServerConnection;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsAcceptor;

use crate::dispatch::{Action, DispatchTable};
use crate::listener::{Closed, TlsInfo, first_byte};
use crate::net::BoxIo;

/// A routed TLS connection.
pub(crate) type Routed<R> = (R, BoxIo, Option<TlsInfo>);

/// The two server configs, built once per listener.
pub(crate) struct Tls {
    upgrade: TlsAcceptor,
    native: TlsAcceptor,
}

impl Tls {
    /// The upgrade uses `cfg` as given. Native TLS offers exactly the table's ALPN names, so an
    /// unknown name fails the handshake with alert 120 (no application protocol, `rpc.md` §8.4).
    pub(crate) fn new<R: Copy + Debug + Send + Sync + 'static>(
        cfg: &Arc<ServerConfig>,
        table: &DispatchTable<R>,
    ) -> Self {
        let mut native = ServerConfig::clone(cfg);
        native.alpn_protocols = table.alpn_names();
        Self {
            upgrade: TlsAcceptor::from(Arc::clone(cfg)),
            native: TlsAcceptor::from(Arc::new(native)),
        }
    }
}

/// After upgrade byte `b`: handshake, then route on the inner byte read under the same deadline.
pub(crate) async fn upgrade<S, R>(
    stream: S,
    b: u8,
    tls: Option<&Tls>,
    table: &DispatchTable<R>,
) -> Result<Routed<R>, Closed>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    R: Copy + Debug + Send + Sync + 'static,
{
    let tls = tls.ok_or(Closed::NoTls(b))?;
    let mut s = tls.upgrade.accept(stream).await.map_err(handshake)?;
    let inner = first_byte(&mut s).await?;
    // The native-TLS byte inside TLS is TLS-in-TLS even when the inner table does not name it.
    let action = if table.is_native_tls(inner) {
        Some(Action::Tls)
    } else {
        table.inner_action(inner)
    };
    let route = decide(action, Closed::Unknown(inner), Closed::TlsInTls(inner))?;
    let info = info(s.get_ref().1);
    Ok((route, Box::new(s), Some(info)))
}

/// Native TLS on first byte `b`, which was read for dispatch and starts the `ClientHello`.
pub(crate) async fn native<S, R>(
    stream: S,
    b: u8,
    tls: Option<&Tls>,
    table: &DispatchTable<R>,
) -> Result<Routed<R>, Closed>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    R: Copy + Debug + Send + Sync + 'static,
{
    let tls = tls.ok_or(Closed::NoTls(b))?;
    let s = tls
        .native
        .accept_with(stream, |c| {
            // Replays the consumed byte. One byte into a fresh connection's buffer cannot fail; if
            // it did, the record would be short and the handshake fails with a reason anyway.
            let replayed = c.read_tls(&mut &[b][..]);
            debug_assert!(matches!(replayed, Ok(1)), "{replayed:?}");
        })
        .await
        .map_err(handshake)?;
    let info = info(s.get_ref().1);
    let action = info
        .alpn
        .as_deref()
        .and_then(|name| table.alpn_action(name));
    let route = decide(action, Closed::NoAlpn, Closed::TlsInTls(b))?;
    Ok((route, Box::new(s), Some(info)))
}

/// A table row to a route or the close: `none` when there is no row, `tls_in_tls` for [`Action::Tls`].
fn decide<R>(action: Option<Action<R>>, none: Closed, tls_in_tls: Closed) -> Result<R, Closed> {
    match action {
        None => Err(none),
        Some(Action::Serve(r)) => Ok(r),
        Some(Action::Refuse(reason)) => Err(Closed::Refused(reason)),
        Some(Action::Tls) => Err(tls_in_tls),
    }
}

#[allow(clippy::needless_pass_by_value)] // used as `map_err(handshake)`
fn handshake(e: std::io::Error) -> Closed {
    Closed::Handshake(e.to_string())
}

fn info(c: &ServerConnection) -> TlsInfo {
    TlsInfo {
        alpn: c.alpn_protocol().map(<[u8]>::to_vec),
        sni: c.server_name().map(str::to_owned),
        peer_certs: c.peer_certificates().map(<[_]>::to_vec).unwrap_or_default(),
    }
}
