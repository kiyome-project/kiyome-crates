//! The product surface: what unsu and ronin use, through crate-root paths only (ruling
//! M4b-Q85).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test-only crate

mod support;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use kiyome_core::Env;
use kiyome_gossip::{
    Delegate, EventStream, Framing, JoinError, Keyring, KeyringHandle, Limits, Memberlist,
    MemberlistConfig, MetaError, Pool, PoolConfig, PoolKeyring, QueryHandle, SecretKey,
    TokioTransport, Transport,
};
use support::{VSN, test_lan};
use tokio_util::sync::CancellationToken;

struct Quiet;
impl Delegate for Quiet {}

// req: ARC-6
#[tokio::test]
async fn product_surface_starts_a_member() {
    let t = TokioTransport;
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = t.udp_local_addr(&udp).unwrap().port();
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .unwrap();
    let key = SecretKey::try_from(vec![7u8; 16]).unwrap();
    let framing = Framing::new().with_keyring(KeyringHandle::new(Keyring::new(Vec::new(), key)));
    let advertise = SocketAddr::from(([127, 0, 0, 1], port));
    let cfg =
        MemberlistConfig::new("a".into(), advertise, test_lan(), framing, VSN, Vec::new()).unwrap();
    let ml: Memberlist<TokioTransport> = Memberlist::start(
        t,
        udp,
        listener,
        cfg,
        Env::system().unwrap(),
        Arc::new(Quiet),
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(ml.local().name, "a");
    assert_eq!(ml.keyring().list().len(), 1);
    // gossip.md §8.7: meta is at most 512 bytes; nothing internal is wrapped (ruling M4b-Q95).
    assert_eq!(
        ml.update_meta(vec![0; 513], Duration::from_secs(1)).await,
        Err(MetaError::TooLong { len: 513, max: 512 })
    );
    ml.shutdown().await;
}

// req: ARC-6
#[test]
fn join_error_display_lists_each_address() {
    let e = JoinError::NoneSucceeded(vec![
        ("10.0.0.1:8301".into(), "connection refused".into()),
        ("n1/10.0.0.2".into(), "remote error: x".into()),
    ]);
    assert_eq!(
        e.to_string(),
        "no join address succeeded: 10.0.0.1:8301: connection refused; n1/10.0.0.2: remote error: x"
    );
}

// req: ARC-6
#[test]
fn framing_new_holds_the_section_9_1_defaults() {
    let f = Framing::new();
    assert_eq!(f.label, None);
    assert!(f.keyring.is_none());
    // gossip.md §9.1: both verification flags on, compression on.
    assert!(f.verify_incoming && f.verify_outgoing && f.compression);
    assert_eq!(f.limits, Limits::default());
}

fn send_sync<T: Send + Sync>() {}
fn is_send<T: Send>(_: &T) {}

type Udp = <TokioTransport as Transport>::Udp;
type Listener = <TokioTransport as Transport>::Listener;

// req: ARC-6
#[test]
fn pool_types_and_futures_are_send() {
    send_sync::<Pool<TokioTransport>>();
    send_sync::<PoolKeyring>();
    send_sync::<EventStream>();
    send_sync::<QueryHandle>();
    // Never called: the closure only makes the compiler check each future's type.
    let _ = |udp: Udp,
             listener: Listener,
             cfg: PoolConfig,
             env: Env,
             pool: Pool<TokioTransport>,
             ring: PoolKeyring,
             key: SecretKey,
             events: &mut EventStream,
             query: &mut QueryHandle| {
        is_send(&Pool::start(
            TokioTransport,
            udp,
            listener,
            cfg,
            env,
            CancellationToken::new(),
        ));
        is_send(&pool.join(&[]));
        is_send(&pool.leave());
        is_send(&pool.force_leave("n", false));
        is_send(&pool.set_tags(BTreeMap::new()));
        is_send(&ring.use_key(&key));
        is_send(&ring.remove(&key));
        is_send(&ring.install(key));
        is_send(&events.recv());
        is_send(&query.next());
        is_send(&pool.shutdown());
    };
}
