// SPDX-License-Identifier: MPL-2.0
//! Checks the copies in the local file store, on request and from time to time, and
//! replaces damaged ones. The check reads only the store: going through the swarm could
//! fetch missing data and hide damage.
use super::*;
use iroh_blobs::api::{Error as BlobError, blobs::{AddPathOptions, BlobStatus, ImportMode}, proto::ExportRangesItem};
use std::io::ErrorKind;
use serde_json::{Value, json};

#[derive(Default, Serialize)]
struct Report {
    verified: usize,
    repaired: usize,
    missing: usize,
    corrupt: usize,
    unreadable: usize,
    uncached: usize,
    partial: usize,
    evicted: usize,
    wanted_known: bool,
    issues: Vec<Value>,
}

impl Report {
    fn inventory(st: &State) -> (Self, Vec<Hash>) {
        // A rename or restore can make us the author without downloading the file.
        // Only a complete local inventory entry promises a readable copy.
        let mut report = Self {
            wanted_known: st.wanted_known,
            uncached: st.wanted.keys().filter(|h| !st.blobs.contains_key(*h)).count(),
            ..Self::default()
        };
        let mut copies = Vec::new();
        for (&hash, item) in &st.blobs {
            if item.complete {
                copies.push(hash);
            } else {
                report.partial += 1;
            }
        }
        (report, copies)
    }

    fn record(&mut self, hash: Hash, result: Result<Check>) {
        let status = match result {
            Ok(Check::Verified) => {
                self.verified += 1;
                return;
            }
            Ok(Check::Missing) => {
                self.missing += 1;
                "missing"
            }
            Ok(Check::Corrupt) => {
                self.corrupt += 1;
                "corrupt"
            }
            Err(_) => {
                self.unreadable += 1;
                "unreadable"
            }
        };
        self.issues.push(json!({ "hash": hash.to_hex().to_string(), "status": status }));
    }

    fn finish(self) -> Value {
        let mut value = serde_json::to_value(&self).expect("serializes");
        value["ok"] = self.issues.is_empty().into();
        value
    }
}

/// How often every copy is checked.
const EVERY: u64 = 30 * 24 * 3600 * 1000;
/// Bytes read per second meanwhile, to leave the disk to others.
const RATE: u64 = 20 << 20;

/// How far the current round of checks is, so that a device that is often restarted also
/// gets to its last copy.
#[derive(Default, Serialize, Deserialize)]
struct Progress {
    /// The round goes in the order of the hashes. This one was checked last.
    after: Option<String>,
    /// Milliseconds since the epoch.
    started: u64,
}

impl Progress {
    /// Whether there is something to check now. Starts the next round when it is time.
    fn due(&mut self, now: u64) -> bool {
        if self.after.is_none() && now.abs_diff(self.started) < EVERY && self.started != 0 {
            return false;
        }
        if self.after.is_none() {
            self.started = now;
        }
        true
    }

    fn rest(&self, mut copies: Vec<(Hash, u64)>) -> Vec<(Hash, u64)> {
        copies.sort_unstable_by_key(|(h, _)| h.to_hex().to_string());
        copies.retain(|(h, _)| self.after.as_ref().is_none_or(|a| *h.to_hex().to_string() > **a));
        copies
    }
}

impl Core {
    /// Check the copies here from time to time, and replace damaged ones.
    pub(super) async fn check_loop(&self) {
        // A phone runs for minutes, on a battery, and nobody counts on its copies.
        if self.set.transient {
            return;
        }
        #[cfg(debug_assertions)]
        let soon = std::env::var_os("KFS_TEST_CHECK_SOON").is_some();
        #[cfg(not(debug_assertions))]
        let soon = false;
        let pause = Duration::from_secs(if soon { 1 } else { 600 });
        let file = self.set.home.join("checked.json");
        let mut progress: Progress =
            std::fs::read(&file).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        loop {
            tokio::select! {
                _ = tokio::time::sleep(pause) => {}
                _ = self.suspect.notified() => {}
            }
            // These first. A good copy may have come online.
            let damaged: Vec<Hash> = self.state.read().unwrap().damaged.iter().copied().collect();
            for hash in damaged {
                self.look_after(hash).await;
            }
            if !progress.due(now_ms()) {
                continue;
            }
            let copies = self.state.read().unwrap().blobs.iter().filter(|(_, b)| b.complete).map(|(h, b)| (*h, b.bytes)).collect();
            let since = Instant::now();
            let mut done = true;
            for (hash, size) in progress.rest(copies) {
                self.look_after(hash).await;
                progress.after = Some(hash.to_hex().to_string());
                tokio::time::sleep(Duration::from_millis(5 + size * 1000 / RATE)).await;
                if since.elapsed() > pause {
                    done = false;
                    break;
                }
            }
            if done {
                progress.after = None;
                if soon {
                    progress.started = 0;
                }
            }
            if let Err(e) = write_private(&file, &serde_json::to_vec(&progress).expect("serializes")) {
                tracing::warn!("saving which copies were checked: {e:#}");
            }
        }
    }

    /// Check one copy and replace it if it is damaged.
    async fn look_after(&self, hash: Hash) {
        if matches!(self.examine(hash).await, Some(Ok(Check::Verified)) | None) {
            return;
        }
        match self.mend(hash).await {
            Ok(()) => tracing::info!(hash = %hash.fmt_short(), "replaced a damaged copy"),
            Err(e) => tracing::warn!(hash = %hash.fmt_short(), "a copy here is damaged and could not be replaced yet: {e:#}"),
        }
    }

    /// Have a copy checked soon that could not be read.
    pub(super) fn suspect(&self, hash: Hash) {
        let mut st = self.state.write().unwrap();
        if st.blobs.get(&hash).is_some_and(|b| b.complete) && st.damaged.insert(hash) {
            self.suspect.notify_one();
        }
    }

    /// Check one copy and remember the outcome. None if it is not here in full (any more).
    async fn examine(&self, hash: Hash) -> Option<Result<Check>> {
        let result = check(&self.store, hash).await;
        let mut st = self.state.write().unwrap();
        // Let normal eviction proceed during a long scan.
        if !st.blobs.get(&hash).is_some_and(|b| b.complete) {
            st.damaged.remove(&hash);
            return None;
        }
        let good = matches!(result, Ok(Check::Verified));
        if if good { st.damaged.remove(&hash) } else { st.damaged.insert(hash) } {
            self.publish.notify_one();
        }
        Some(result)
    }

    /// Replace a damaged copy with a good one from another device. The damaged one stays
    /// until the other is here in full, since most of it may still be readable.
    async fn mend(&self, hash: Hash) -> Result<()> {
        let _one = self.mending.lock().await;
        let size = self.state.read().unwrap().blobs.get(&hash).context("it is not stored here any more")?.bytes;
        ensure!(storage::disk_budget(self.disk_available()) / 2 > size, "not enough disk space");
        let dir = self.temp("repair");
        let result = async {
            std::fs::create_dir_all(&dir)?;
            let spare: Store = FsStore::load(&dir).await.map_err(|e| anyhow::anyhow!("{e}"))?.into();
            let file = dir.join("good");
            let fetched = async {
                self.swarm.fetch_into(&spare, hash, size).await?;
                spare.blobs().export(hash, &file).finish().await?;
                anyhow::Ok(())
            }
            .await;
            spare.shutdown().await.ok();
            fetched?;
            // The store hashes it, and then puts it in the place of the damaged file in one step.
            let opts = AddPathOptions { path: file, format: BlobFormat::Raw, mode: ImportMode::Copy };
            let tag = self.store.blobs().add_path_with_opts(opts).temp_tag().await?;
            ensure!(tag.hash() == hash, "the good copy changed on this disk");
            ensure!(matches!(self.examine(hash).await, Some(Ok(Check::Verified))), "it is still damaged");
            Ok(())
        }
        .await;
        std::fs::remove_dir_all(&dir).ok();
        result
    }

    pub(super) async fn verify(&self, repair: bool) -> Value {
        let (mut report, mut copies) = Report::inventory(&self.state.read().unwrap());
        copies.sort_unstable();
        for hash in copies {
            let Some(result) = self.examine(hash).await else {
                report.evicted += 1;
                continue;
            };
            if repair && !matches!(result, Ok(Check::Verified)) {
                match self.mend(hash).await {
                    Ok(()) => {
                        report.repaired += 1;
                        report.verified += 1;
                        continue;
                    }
                    Err(e) => tracing::warn!(hash = %hash.fmt_short(), "could not repair a copy: {e:#}"),
                }
            }
            report.record(hash, result);
        }
        report.finish()
    }
}

#[derive(Debug, PartialEq)]
enum Check {
    Verified,
    Missing,
    Corrupt,
}

async fn check(store: &Store, hash: Hash) -> Result<Check> {
    let BlobStatus::Complete { .. } = store.blobs().status(hash).await? else {
        return Ok(Check::Missing);
    };
    let stream = store.blobs().export_ranges(hash, 0..).stream();
    tokio::pin!(stream);
    let mut digest = blake3::Hasher::new();
    while let Some(item) = stream.next().await {
        match item {
            ExportRangesItem::Size(_) => {}
            ExportRangesItem::Data(leaf) => { digest.update(&leaf.data); }
            ExportRangesItem::Error(BlobError::Io(e)) => return match e.kind() {
                ErrorKind::NotFound => Ok(Check::Missing),
                ErrorKind::UnexpectedEof => Ok(Check::Corrupt),
                _ => Err(e.into()),
            },
        }
    }
    Ok(if digest.finalize().as_bytes() == hash.as_bytes() { Check::Verified } else { Check::Corrupt })
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh_blobs::store::mem::MemStore;

    #[tokio::test]
    async fn only_promised_copies_can_be_missing() -> Result<()> {
        let store: Store = MemStore::new().into();
        let good = store.blobs().add_bytes(b"sealed".to_vec()).with_named_tag("file").await?.hash;
        let missing = Hash::new("missing");
        let remote = Hash::new("remote");
        let partial = Hash::new("partial");
        let mut st = State::default();
        st.wanted.extend([(remote, 6), (partial, 7), (missing, 7)]);
        st.mine.insert(remote); // Restored here without fetching.
        for hash in [good, missing, partial] {
            st.blobs.insert(hash, storage::Item { bytes: 6, complete: hash != partial, used: Instant::now() });
        }
        let (mut report, copies) = Report::inventory(&st);
        for hash in copies {
            report.record(hash, check(&store, hash).await);
        }
        let value = report.finish();
        assert_eq!(value["verified"], 1);
        assert_eq!(value["uncached"], 1);
        assert_eq!(value["partial"], 1);
        assert_eq!(value["missing"], 1);
        assert_eq!(value["ok"], false);
        assert_eq!(value["issues"], json!([{ "hash": missing.to_hex().to_string(), "status": "missing" }]));
        Ok(())
    }

    #[test]
    fn a_round_goes_on_after_a_restart_and_repeats() {
        let copies: Vec<_> = (0..20u8).map(|i| (Hash::new([i]), 1)).collect();
        let mut p = Progress::default();
        assert!(p.due(1000));
        let all = p.rest(copies.clone());
        assert_eq!(all.len(), 20);
        p.after = Some(all[7].0.to_hex().to_string());
        let mut p: Progress = serde_json::from_slice(&serde_json::to_vec(&p).unwrap()).unwrap();
        assert!(p.due(2000) && p.started == 1000);
        assert_eq!(p.rest(copies), all[8..]);
        p.after = None;
        assert!(!p.due(1000 + EVERY - 1));
        assert!(p.due(1000 + EVERY));
        // A clock that was far ahead does not put the next round off for years.
        let mut p = Progress { after: None, started: 1000 * EVERY };
        assert!(p.due(EVERY));
    }

    #[test]
    fn read_errors_are_failures_without_exposing_local_paths() {
        let mut report = Report::default();
        report.record(Hash::new("bad"), Err(anyhow::anyhow!("private path")));
        let value = report.finish();
        assert_eq!(value["ok"], false);
        assert_eq!(value["unreadable"], 1);
        assert!(!value.to_string().contains("private path"));
    }
}
