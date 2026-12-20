//! Supervisor behaviour under a fake clock.

#![allow(clippy::unwrap_used)] // test-only crate

use std::sync::{Arc, Mutex};
use std::time::Duration;

use kiyome_core::{ShutdownError, Supervisor};
use kiyome_testkit::FakeClock;

#[tokio::test]
async fn spawned_tasks_see_cancellation() {
    let clock = FakeClock::default();
    let sup = Supervisor::new("root");
    let handle = sup.spawn(|token| async move {
        token.cancelled().await;
        "stopped"
    });
    assert_eq!(sup.running(), 1);
    assert!(!sup.is_cancelled());
    sup.shutdown(&clock, Duration::from_secs(5)).await.unwrap();
    assert!(sup.is_cancelled());
    assert_eq!(handle.await.unwrap(), "stopped");
}

#[tokio::test]
async fn children_are_cancelled_and_awaited_before_parent() {
    let clock = FakeClock::default();
    let finished = Arc::new(Mutex::new(Vec::new()));
    let root = Supervisor::new("root");
    let first = root.child("first");
    let second = root.child("second");
    assert_eq!(second.name(), "root/second");
    for sup in [&root, &first, &second] {
        let finished = Arc::clone(&finished);
        let name = sup.name().to_owned();
        sup.spawn(move |token| async move {
            token.cancelled().await;
            finished.lock().unwrap().push(name);
        });
    }
    root.shutdown(&clock, Duration::from_secs(5)).await.unwrap();
    assert!(first.is_cancelled() && second.is_cancelled());
    assert_eq!(finished.lock().unwrap().len(), 3);
    assert_eq!(root.running() + first.running() + second.running(), 0);
}

#[tokio::test]
async fn shutdown_times_out_on_stuck_task() {
    let clock = FakeClock::default();
    let sup = Supervisor::new("stuck");
    sup.spawn(|_token| std::future::pending::<()>());
    let shutdown_clock = clock.clone();
    let waiter =
        tokio::spawn(async move { sup.shutdown(&shutdown_clock, Duration::from_secs(10)).await });
    while clock.pending_sleepers() == 0 {
        tokio::task::yield_now().await;
    }
    clock.advance(Duration::from_secs(10));
    let err = waiter.await.unwrap().unwrap_err();
    assert_eq!(
        err,
        ShutdownError {
            name: "stuck".into(),
            remaining: 1
        }
    );
    assert!(err.to_string().contains("1 task(s) still running"));
}

#[tokio::test]
async fn child_timeout_propagates() {
    let clock = FakeClock::default();
    let root = Supervisor::new("root");
    let child = root.child("child");
    child.spawn(|_token| std::future::pending::<()>());
    let shutdown_clock = clock.clone();
    let waiter =
        tokio::spawn(async move { root.shutdown(&shutdown_clock, Duration::from_secs(1)).await });
    while clock.pending_sleepers() == 0 {
        tokio::task::yield_now().await;
    }
    clock.advance(Duration::from_secs(1));
    assert_eq!(waiter.await.unwrap().unwrap_err().name, "root/child");
}
