//! Structured task supervision with ordered shutdown (spec 03 §3).
//!
//! A [`Supervisor`] owns a cancellation token and a task tracker. Child
//! supervisors are shut down before their parent, in reverse creation order, so
//! subsystems started later (which may depend on earlier ones) stop first.

use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::Clock;

/// Shutdown did not complete within the grace period.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("supervisor {name:?}: {remaining} task(s) still running after shutdown grace period")]
pub struct ShutdownError {
    /// Name of the supervisor that timed out.
    pub name: String,
    /// Number of tasks still running.
    pub remaining: usize,
}

/// Supervises a group of tasks and its child supervisors.
#[derive(Debug, Clone)]
pub struct Supervisor {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    name: String,
    token: CancellationToken,
    tracker: TaskTracker,
    children: Mutex<Vec<Supervisor>>,
}

impl Supervisor {
    /// Creates a root supervisor.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self::with_token(name.into(), CancellationToken::new())
    }

    fn with_token(name: String, token: CancellationToken) -> Self {
        Self {
            inner: Arc::new(Inner {
                name,
                token,
                tracker: TaskTracker::new(),
                children: Mutex::new(Vec::new()),
            }),
        }
    }

    /// The supervisor's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.inner.name
    }

    /// Creates a child supervisor that is cancelled with this one and shut down before it.
    #[must_use]
    pub fn child(&self, name: impl Into<String>) -> Self {
        let child = Self::with_token(
            format!("{}/{}", self.inner.name, name.into()),
            self.inner.token.child_token(),
        );
        self.children().push(child.clone());
        child
    }

    /// A token that is cancelled when this supervisor shuts down.
    #[must_use]
    pub fn token(&self) -> CancellationToken {
        self.inner.token.child_token()
    }

    /// Whether shutdown has started.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.inner.token.is_cancelled()
    }

    /// Number of running tasks owned directly by this supervisor.
    #[must_use]
    pub fn running(&self) -> usize {
        self.inner.tracker.len()
    }

    /// Spawns a task. The closure receives a token that is cancelled on shutdown.
    pub fn spawn<F, Fut>(&self, task: F) -> JoinHandle<Fut::Output>
    where
        F: FnOnce(CancellationToken) -> Fut,
        Fut: Future + Send + 'static,
        Fut::Output: Send + 'static,
    {
        self.inner.tracker.spawn(task(self.token()))
    }

    /// Cancels all tasks and waits for them, children first, within `grace` in total.
    ///
    /// # Errors
    /// Returns the first supervisor whose tasks did not finish in time.
    pub async fn shutdown(&self, clock: &dyn Clock, grace: Duration) -> Result<(), ShutdownError> {
        let deadline = clock.monotonic().saturating_add(grace);
        self.inner.token.cancel();
        self.shutdown_until(clock, deadline).await
    }

    fn shutdown_until<'a>(
        &'a self,
        clock: &'a dyn Clock,
        deadline: Duration,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<(), ShutdownError>> + Send + 'a>> {
        Box::pin(async move {
            let children: Vec<Supervisor> = self.children().iter().rev().cloned().collect();
            for child in children {
                child.shutdown_until(clock, deadline).await?;
            }
            self.inner.tracker.close();
            let remaining = deadline.saturating_sub(clock.monotonic());
            tokio::select! {
                () = self.inner.tracker.wait() => Ok(()),
                () = clock.sleep(remaining) => Err(ShutdownError {
                    name: self.inner.name.clone(),
                    remaining: self.inner.tracker.len(),
                }),
            }
        })
    }

    fn children(&self) -> std::sync::MutexGuard<'_, Vec<Supervisor>> {
        self.inner
            .children
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poisoned_children_lock_is_tolerated() {
        let root = Supervisor::new("root");
        let r2 = root.clone();
        let _ = std::thread::spawn(move || {
            let _guard = r2.inner.children.lock().unwrap();
            panic!("poison");
        })
        .join();
        let _child = root.child("after-poison");
        assert_eq!(root.children().len(), 1);
    }
}
