//! The public `TurmoilTransport` (feature `turmoil`, ruling M4d-Q9): two pools on it join.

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
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use kiyome_core::{Env, SystemClock};
use kiyome_gossip::{
    MemberStatus, MemberlistConfig, Pool, PoolConfig, SerfConfig, Transport, TurmoilTransport,
};
use kiyome_testkit::{SeededRng, SeqIdGen};
use support::{PORT, TICK, VSN, plain, test_lan, test_serf};
use tokio_util::sync::CancellationToken;

// req: ARC-7
#[test]
fn turmoil_transport_joins_two_pools() {
    let mut sim = turmoil::Builder::new()
        .simulation_duration(Duration::from_secs(60))
        .tick_duration(TICK)
        .min_message_latency(TICK)
        .max_message_latency(TICK)
        .build();
    let alive: Arc<[AtomicUsize; 2]> = Arc::default();
    for (i, name) in ["a", "b"].into_iter().enumerate() {
        let alive = alive.clone();
        sim.host(name, move || {
            let alive = alive.clone();
            async move {
                let advertise = SocketAddr::new(turmoil::lookup(name), PORT);
                let udp = turmoil::net::UdpSocket::bind(("0.0.0.0", PORT)).await?;
                let listener = turmoil::net::TcpListener::bind(("0.0.0.0", PORT)).await?;
                let ml = MemberlistConfig::new(
                    name.into(),
                    advertise,
                    test_lan(),
                    plain(),
                    VSN,
                    vec![],
                )?;
                let cfg = PoolConfig::new(ml, SerfConfig::new(BTreeMap::new(), test_serf())?);
                let env = Env::new(
                    Arc::new(SystemClock::new()),
                    Arc::new(SeededRng::new(i as u64)),
                    Arc::new(SeqIdGen::default()),
                );
                let (pool, _events) = Pool::start(
                    TurmoilTransport,
                    udp,
                    listener,
                    cfg,
                    env,
                    CancellationToken::new(),
                )
                .await?;
                if name == "b" {
                    // By name, so `resolve` is the transport's.
                    assert_eq!(pool.join(&["a".into()]).await?, 1);
                }
                loop {
                    let n = pool
                        .members()
                        .iter()
                        .filter(|m| m.status == MemberStatus::Alive)
                        .count();
                    alive[i].store(n, Ordering::SeqCst);
                    tokio::time::sleep(TICK).await;
                }
            }
        });
    }
    let seen = alive.clone();
    sim.client("test", async move {
        while seen.iter().any(|n| n.load(Ordering::SeqCst) != 2) {
            assert!(
                turmoil::sim_elapsed().unwrap() <= Duration::from_secs(5),
                "alive: {seen:?}"
            );
            tokio::time::sleep(TICK).await;
        }
        Ok(())
    });
    sim.run().unwrap();
}

// req: ARC-7
#[test]
fn turmoil_resolve_gives_an_unknown_name_an_address() {
    let mut sim = turmoil::Builder::new().tick_duration(TICK).build();
    sim.host("a", || async { std::future::pending().await });
    sim.client("test", async {
        // As documented: `turmoil::lookup`, so no error, and an address no host has.
        let ips = TurmoilTransport.resolve("nowhere").await?;
        assert_eq!(ips.len(), 1, "{ips:?}");
        assert_ne!(ips[0], turmoil::lookup("a"));
        Ok(())
    });
    sim.run().unwrap();
}
