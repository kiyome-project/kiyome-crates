//! The server RPC port: one listener that dispatches each connection on its first byte
//! (ADR-0015, unsu `docs/protocol/rpc.md` §1 and §8.1).
//!
//! The product passes the [`DispatchTable`]; this crate holds no Consul or Nomad byte (M4-Q2).
//! Every connection that ends ends in a [`Report`] to the product's callback (M4-Q5).
//! The client side is [`dial`] for raw streams and [`Pool`] for msgpack-RPC calls.

pub mod client;
pub mod codec;
pub mod dispatch;
pub mod listener;
pub mod net;
pub mod server;
mod tls;

pub use client::{CallError, ClientTls, HeldReply, NoAlpn, Pool, PoolConfig, Preamble, dial};
pub use codec::{EMPTY_MAP, ReadError, RequestHeader, ResponseHeader, ValueReader};
pub use dispatch::{Action, DispatchTable};
pub use listener::{Closed, Conn, Handler, ListenerConfig, Report, TlsInfo, serve};
#[cfg(feature = "turmoil")]
pub use net::TurmoilNet;
pub use net::{BoxIo, Io, Net, TokioNet};
pub use rustls;
pub use server::{
    Body, BodyDeadline, ChargedReply, ErrorReply, Reply, Router, SessionConfig, SessionError,
    StreamByte, StreamClosed, StreamHandler, StreamReport, serve_session,
};
