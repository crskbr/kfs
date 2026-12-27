// SPDX-License-Identifier: MPL-2.0
//! One stop signal per pool. Each task subscribes *before* it is spawned. The
//! receiver is also its ticket: closed() waits even for aborted JoinSet children
//! and blocking work whose caller has gone away.
use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
use tokio::{sync::watch, task::JoinHandle};

#[derive(Clone, Debug, Default)]
pub(crate) struct Tasks(watch::Sender<bool>, Arc<AtomicBool>);

// Tokio catches a panic in a spawned task. Remember it for the owner even
// when no one is awaiting that task's JoinHandle.
struct OnPanic(Arc<AtomicBool>);

impl Drop for OnPanic {
    fn drop(&mut self) {
        if std::thread::panicking() { self.0.store(true, Ordering::Release) }
    }
}

impl Tasks {
    pub fn failed(&self) -> bool { self.1.load(Ordering::Acquire) }

    pub fn ticket(&self) -> watch::Receiver<bool> {
        self.0.subscribe()
    }

    pub fn stopping(&self) -> bool {
        *self.0.borrow()
    }

    pub fn cancel(&self) {
        self.0.send_replace(true);
    }

    pub async fn drained(&self) {
        self.0.closed().await;
    }

    #[cfg(test)]
    pub fn count(&self) -> usize {
        self.0.receiver_count()
    }

    pub async fn cancelled(&self) {
        self.ticket().wait_for(|done| *done).await.ok();
    }

    /// Work with its own safe stopping points (imports, publication, staging).
    pub fn track<F: Future>(&self, work: F) -> impl Future<Output = F::Output> + use<F> {
        // Drop the work (and any Core in it) before the ticket, even when
        // an enclosing JoinSet aborts a task before its first poll.
        let tracked = (work, self.ticket(), OnPanic(self.1.clone()));
        async move {
            let (work, _ticket, _panic) = tracked;
            work.await
        }
    }

    /// For waits and network work that can be dropped at any await point.
    pub fn until_stop<F: Future>(&self, work: F) -> impl Future<Output = Option<F::Output>> + use<F> {
        let tracked = (work, self.ticket(), OnPanic(self.1.clone()));
        async move {
            let (work, mut stop, _panic) = tracked;
            tokio::select! {
                biased;
                _ = stop.wait_for(|done| *done) => None,
                output = work => Some(output),
            }
        }
    }

    pub fn spawn(&self, work: impl Future<Output = ()> + Send + 'static) {
        if !self.stopping() {
            tokio::spawn(self.until_stop(work));
        }
    }

    pub fn blocking<T: Send + 'static>(&self, f: impl FnOnce() -> T + Send + 'static) -> JoinHandle<T> {
        let ticket = (self.ticket(), OnPanic(self.1.clone()));
        tokio::task::spawn_blocking(move || {
            let _ticket = ticket;
            f()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn catches_worker_failure_even_without_a_joiner() {
        let tasks = Tasks::default();
        tasks.spawn(async { panic!("test hook") });
        tasks.drained().await;
        assert!(tasks.failed());
    }
}
