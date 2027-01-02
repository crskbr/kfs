// SPDX-License-Identifier: MPL-2.0
use iroh::{endpoint::Connection, protocol::{AcceptError, ProtocolHandler}};
use iroh_blobs::provider::{StreamPair, events::EventSender, handle_stream};

use super::*;

// BlobsProtocol detaches each stream and shuts the store before the router
// closes its connections. Use the same stream handler, but own its lifetime.
#[derive(Debug)]
pub(super) struct ServeBlobs(pub Store, pub tasks::Tasks);

impl ProtocolHandler for ServeBlobs {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let Self(store, tasks) = self;
        while let Some(Ok(pair)) = tasks.until_stop(StreamPair::accept(&conn, EventSender::DEFAULT)).await {
            let store = store.clone();
            tasks.spawn(async move { handle_stream(pair, store).await.ok(); });
        }
        Ok(())
    }
}

pub(super) async fn close(router: &Router, ep: &Endpoint, store: &Store) {
    // Router joins its accept tasks and closes the endpoint. Even on error
    // finish closing locally before draining the store's own workers.
    if let Err(e) = router.shutdown().await {
        tracing::warn!("stopping router: {e}");
        ep.close().await;
    }
    close_store(store).await;
}

pub(super) async fn close_store(store: &Store) {
    if let Err(e) = store.wait_idle().await {
        tracing::warn!("draining blob store: {e}");
    }
    if let Err(e) = store.sync_db().await {
        tracing::warn!("syncing blob store: {e}");
    }
    if let Err(e) = store.shutdown().await {
        tracing::warn!("closing blob store: {e}");
    }
}

impl Core {
    pub(super) async fn close(&self) {
        close(&self.router, &self.ep, &self.store).await;
        if let Some(path) = self.socket.lock().unwrap().take() {
            std::fs::remove_file(path).ok();
        }
    }

    /// The first caller chooses the budget. Dropping a waiter cannot cancel
    /// a commit, and every waiter sees the same elapsed time. The caller
    /// owning pool.lock must await this before letting go of the lock.
    pub async fn stop(self: &Arc<Self>, deadline: Instant) -> Duration {
        let mut done = self.stopped.get_or_init(|| {
            let started = Instant::now();
            self.tasks.cancel();
            let (tx, rx) = watch::channel(None);
            let core = self.clone();
            tokio::spawn(async move {
                core.finish(deadline).await;
                drop(core);
                tx.send_replace(Some(started.elapsed()));
            });
            rx
        }).clone();
        let elapsed = done.wait_for(Option::is_some).await.expect("pool shutdown panicked");
        elapsed.unwrap()
    }

    async fn finish(&self, deadline: Instant) {
        self.tasks.drained().await;
        // The encrypted copies are gone, so the readable ones have to stay, and a list written to
        // the store would be gone as well.
        if self.store_gone() {
            if let Err(e) = self.copy_list(true).await {
                tracing::warn!("saving the copy of the file list: {e:#}");
            }
            self.save_peers();
            return self.close().await;
        }
        self.settle_on_stop().await;
        if Instant::now() < deadline && (self.role().is_some() || self.leaving.load(Ordering::Relaxed)) {
            let mut last = self.last.lock().await;
            if let Err(e) = self.publish_once(&mut last, Some(deadline)).await {
                tracing::warn!("last announcement: {e:#}");
            }
            // The last publication can itself make more files safe to remove.
            self.settle_on_stop().await;
        }
        if !self.leaving.load(Ordering::Relaxed) && let Err(e) = self.copy_list(true).await {
            tracing::warn!("saving the copy of the file list: {e:#}");
        }
        self.save_peers();
        self.close().await;
    }
}
