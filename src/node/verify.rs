// SPDX-License-Identifier: MPL-2.0
//! Checks the copies in the local file store, on request and from time to time, and
//! replaces damaged ones. The check reads only the store: going through the swarm could
//! fetch missing data and hide damage.
use super::*;
use iroh_blobs::api::{Error as BlobError, blobs::{AddPathOptions, BlobStatus, ImportMode}, proto::ExportRangesItem};
use iroh_blobs::store::IROH_BLOCK_SIZE;
use std::io::ErrorKind;
use serde_json::{Value, json};

/// Counts are over stored blobs (whole files up to 4 MiB, plus chunk lists and chunks).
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
        for (&hash, item) in st.blobs.iter() {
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

/// The store keeps blobs up to this size in its database, and larger ones in files.
const IN_DATABASE: u64 = 16 << 10;
/// How often to look whether the files of all copies are still there.
const LOOK_EVERY: Duration = Duration::from_secs(60);
/// How often to compare their sizes as well, which takes a call for each file.
const SIZES_EVERY: Duration = Duration::from_secs(30 * 60);
/// Copies repaired at once.
const MEND_AT_ONCE: usize = 8;
/// Good copies that may gather on the disk before they are put in place.
const MEND_BYTES: u64 = 256 << 20;
/// How long to wait for the store to let go of a damaged file that was replaced.
const LET_GO: Duration = Duration::from_secs(5);
/// The first wait before trying again to replace damaged copies. It doubles up to the usual pause.
const MEND_AGAIN: Duration = Duration::from_secs(5);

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

#[cfg(test)]
thread_local! { static CURSOR_CHECKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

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
        copies.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        if let Some(after) = &self.after {
            let skip = copies.partition_point(|(h, _)| {
                #[cfg(test)]
                CURSOR_CHECKS.with(|n| n.set(n.get() + 1));
                h.to_hex().as_str() <= after.as_str()
            });
            copies.drain(..skip);
        }
        copies
    }
}

impl Core {
    /// Check the copies here from time to time, and replace damaged ones.
    pub(super) async fn check_loop(&self) {
        #[cfg(debug_assertions)]
        let soon = std::env::var_os("PUDDLE_TEST_CHECK_SOON").is_some();
        #[cfg(not(debug_assertions))]
        let soon = false;
        let pause = Duration::from_secs(if soon { 1 } else { 600 });
        let mut again = MEND_AGAIN;
        let file = self.set.home.join("checked.json");
        let mut progress: Progress =
            std::fs::read(&file).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        loop {
            let waiting = !self.state.read().unwrap().damaged.is_empty();
            tokio::select! {
                _ = tokio::time::sleep(if waiting { again.min(pause) } else { pause }) => {}
                _ = self.suspect.notified() => again = MEND_AGAIN,
            }
            // These first. A good copy may have come online.
            let damaged: Vec<Hash> = self.state.read().unwrap().damaged.iter().copied().collect();
            if !damaged.is_empty() {
                let mended = self.look_after_all(damaged).await;
                again = if mended > 0 { MEND_AGAIN } else { (again * 2).min(pause) };
            }
            // A phone runs for minutes, on a battery, and nobody counts on its copies.
            if self.set.transient || !progress.due(now_ms()) {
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

    /// Notice when the files of copies disappear: somebody cleans up a folder they do not know,
    /// or a disk loses files. The store's database goes on listing them, so without this others
    /// would count on the copies until the monthly check.
    pub(super) async fn look_loop(&self) {
        if self.set.transient {
            return;
        }
        let data = self.set.home.join("blobs/data");
        let changed = || std::fs::metadata(&data).and_then(|m| m.modified()).ok();
        let (mut seen, mut sizes) = (changed(), Instant::now());
        loop {
            tokio::time::sleep(LOOK_EVERY).await;
            let now = changed();
            let all = sizes.elapsed() > SIZES_EVERY;
            // Adding or deleting a file changes the time of its folder.
            if now.is_some() && now == seen && !all {
                continue;
            }
            (seen, sizes) = (now, if all { Instant::now() } else { sizes });
            if !self.lost_listings().await.is_empty() {
                self.publish.notify_one();
            }
            let copies = self.state.read().unwrap().blobs.iter().filter(|(_, b)| b.complete).map(|(h, b)| (*h, b.bytes)).collect();
            let mut lost = self.without_file(copies, all).await;
            {
                let mut st = self.state.write().unwrap();
                lost.retain(|h| st.blobs.get(h).is_some_and(|b| b.complete) && st.damaged.insert(*h));
            }
            if !lost.is_empty() {
                tracing::warn!(copies = lost.len(), "the files of some copies here are gone; fetching them again from other devices");
                self.publish_soon();
                self.suspect.notify_one();
            }
        }
    }

    /// Listings are blobs too. Has those of this device whose files are gone written again, and
    /// forgets those kept for others, who have them.
    pub(super) async fn lost_listings(&self) -> HashSet<Hash> {
        let own = self.tagged("own/").await;
        let kept: HashSet<Hash> = self.state.read().unwrap().kept.values().flatten().copied().collect();
        let mut listed = Vec::new();
        for &hash in own.union(&kept) {
            if let Ok(BlobStatus::Complete { size }) = self.store.blobs().status(hash).await {
                listed.push((hash, size));
            }
        }
        let lost: HashSet<Hash> = self.without_file(listed, true).await.into_iter().collect();
        let gone: Vec<(EndpointId, Hash)> = {
            let mut st = self.state.write().unwrap();
            st.kept.iter_mut().flat_map(|(id, kept)| {
                let gone: Vec<_> = kept.intersection(&lost).map(|h| (*id, *h)).collect();
                kept.retain(|h| !lost.contains(h));
                gone
            }).collect()
        };
        for (id, h) in gone {
            self.store.tags().delete(format!("peer/{id}/{}", h.to_hex())).await.ok();
        }
        let lost: HashSet<Hash> = lost.intersection(&own).copied().collect();
        self.relist.lock().unwrap().extend(&lost);
        lost
    }

    /// Those of `copies`, complete blobs with their sizes, that have no file in the store
    /// although they need one. With `sizes`, also those whose file has another length.
    pub(super) async fn without_file(&self, copies: Vec<(Hash, u64)>, sizes: bool) -> Vec<Hash> {
        let dir = self.set.home.join("blobs/data");
        match self.tasks.blocking(move || without_file(&dir, copies, sizes)).await {
            Ok(Ok(lost)) => lost,
            // Says nothing about the copies. Reading one finds out.
            Ok(Err(e)) => {
                tracing::warn!("looking for the files of the copies here: {e}");
                Vec::new()
            }
            Err(_) => Vec::new(),
        }
    }

    /// Check copies and replace the damaged ones, several at once. Returns how many it replaced.
    async fn look_after_all(&self, mut hashes: Vec<Hash>) -> usize {
        // The store cannot put a file in a folder that somebody deleted.
        for dir in ["blobs/data", "blobs/temp"] {
            std::fs::create_dir_all(self.set.home.join(dir)).ok();
        }
        let mut mended = 0;
        let mut first = None;
        while !hashes.is_empty() && !self.tasks.stopping() {
            let batch: Vec<Hash> = {
                let st = self.state.read().unwrap();
                let mut bytes = 0u64;
                let n = hashes.iter().take_while(|h| {
                    let fits = bytes < MEND_BYTES;
                    bytes = bytes.saturating_add(st.blobs.get(*h).map_or(0, |b| b.bytes));
                    fits
                }).count().clamp(1, 256);
                hashes.drain(..n).collect()
            };
            let _one = self.mending.lock().await;
            let spare = match Spare::open(self.temp("repair")).await {
                Ok(spare) => spare,
                Err(e) => {
                    tracing::warn!("cannot repair copies: {e:#}");
                    break;
                }
            };
            // The store can still read a deleted file that it has open.
            let sizes = {
                let st = self.state.read().unwrap();
                batch.iter().filter_map(|h| Some((*h, st.blobs.get(h)?.bytes))).collect()
            };
            let gone: HashSet<Hash> = self.without_file(sizes, true).await.into_iter().collect();
            let mut running = n0_future::stream::iter(batch)
                .map(|hash| {
                    let (spare, gone) = (&spare, gone.contains(&hash));
                    async move {
                        match self.examine(hash).await {
                            None => Ok(false),
                            Some(Ok(Check::Verified)) if !gone => Ok(false),
                            _ => self.mend_from(spare, hash).await.map(|()| true).map_err(|e| (hash, e)),
                        }
                    }
                })
                .buffered_unordered(MEND_AT_ONCE);
            while let Some(r) = running.next().await {
                match r {
                    Ok(done) => mended += usize::from(done),
                    Err((hash, e)) => {
                        // They tend to fail together, so only the first is worth a warning.
                        tracing::debug!(hash = %hash.fmt_short(), "could not replace a damaged copy: {e:#}");
                        first.get_or_insert((hash, e));
                    }
                }
            }
            drop(running);
            spare.close().await;
        }
        if mended > 0 {
            tracing::info!(copies = mended, "replaced damaged copies");
            self.publish.notify_one();
        }
        if let Some((hash, e)) = first {
            let left = self.state.read().unwrap().damaged.len();
            tracing::warn!(hash = %hash.fmt_short(), left, "copies here are damaged and could not be replaced yet: {e:#}");
        }
        mended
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

    /// Replace the copies behind a file that could not be read, while somebody waits for it on a
    /// phone. False if none was replaced, and then trying again is of no use.
    pub(crate) async fn mended(&self, f: &FileBody) -> bool {
        if !self.set.transient {
            return false;
        }
        let damaged = |hash: &Hash| self.state.read().unwrap().damaged.contains(hash);
        let mut hashes = vec![f.hash];
        if f.is_chunked() && !damaged(&f.hash) && let Ok(list) = self.chunk_list(f).await {
            hashes.extend(list.compact().into_iter().map(|(h, _)| h));
        }
        hashes.retain(damaged);
        if hashes.is_empty() {
            return false;
        }
        // `check_loop` may be replacing them as well. The second to come finds them good.
        self.look_after_all(hashes.clone()).await;
        hashes.iter().any(|h| !damaged(h))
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
            self.publish_soon();
        }
        Some(result)
    }

    /// Replace a damaged copy with a good one from another device. The damaged one stays
    /// until the other is here in full, since most of it may still be readable.
    async fn mend(&self, hash: Hash) -> Result<()> {
        let _one = self.mending.lock().await;
        let spare = Spare::open(self.temp("repair")).await?;
        let result = self.mend_from(&spare, hash).await;
        spare.close().await;
        result
    }

    async fn mend_from(&self, spare: &Spare, hash: Hash) -> Result<()> {
        let size = self.state.read().unwrap().blobs.get(&hash).context("it is not stored here any more")?.bytes;
        ensure!(storage::disk_budget(self.disk_available()) / 2 > size, "not enough disk space");
        spare.replace(&self.swarm, &self.store, hash, size).await?;
        ensure!(matches!(self.examine(hash).await, Some(Ok(Check::Verified))), "it is still damaged");
        Ok(())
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

/// A store of its own for good copies, until they are checked and take the place of damaged ones.
pub(super) struct Spare {
    dir: PathBuf,
    store: Store,
}

impl Spare {
    pub async fn open(dir: PathBuf) -> Result<Self> {
        std::fs::create_dir_all(&dir)?;
        match FsStore::load(&dir).await {
            Ok(store) => Ok(Self { dir, store: store.into() }),
            Err(e) => {
                std::fs::remove_dir_all(&dir).ok();
                Err(anyhow::anyhow!("{e}"))
            }
        }
    }

    /// Fetch a good copy, and put it in the place of the one in `store`.
    pub async fn replace(&self, swarm: &Swarm, store: &Store, hash: Hash, size: u64) -> Result<()> {
        swarm.fetch_into(&self.store, hash, size).await?;
        let file = self.dir.join(format!("good-{}", hash.to_hex()));
        self.store.blobs().export(hash, &file).finish().await?;
        // The store hashes it, and then puts it in the place of the damaged file in one step.
        let opts = AddPathOptions { path: file.clone(), format: BlobFormat::Raw, mode: ImportMode::Copy };
        let tag = store.blobs().add_path_with_opts(opts).temp_tag().await?;
        std::fs::remove_file(&file).ok();
        ensure!(tag.hash() == hash, "the good copy changed on this disk");
        // While anything uses a blob, the store reads it from the file it has open, and that is
        // still the damaged one. It opens the good one once they are done.
        let end = Instant::now() + LET_GO;
        let mut pause = Duration::from_millis(10);
        while !matches!(check(store, hash).await, Ok(Check::Verified)) && Instant::now() < end {
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(Duration::from_millis(250));
        }
        Ok(())
    }

    pub async fn close(self) {
        self.store.shutdown().await.ok();
        std::fs::remove_dir_all(&self.dir).ok();
    }
}

pub(super) fn without_file(dir: &std::path::Path, copies: Vec<(Hash, u64)>, sizes: bool) -> std::io::Result<Vec<Hash>> {
    // A large blob has its hash tree in a second file, and the store cannot open it without.
    let needs_tree = |size: u64| bao_tree::BaoTree::new(size, IROH_BLOCK_SIZE).outboard_size() > IN_DATABASE;
    // For a few, looking for each is cheaper than reading a folder that may have a million.
    if copies.len() < 256 {
        let mut lost = Vec::new();
        let len = |hash: &Hash, kind: &str| match std::fs::metadata(dir.join(format!("{}.{kind}", hash.to_hex()))) {
            Ok(m) => Ok(Some(m.len())),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        };
        for (hash, size) in copies.into_iter().filter(|(_, size)| *size > IN_DATABASE) {
            let whole = len(&hash, "data")?.is_some_and(|len| !sizes || len == size);
            if !whole || needs_tree(size) && len(&hash, "obao4")?.is_none() {
                lost.push(hash);
            }
        }
        return Ok(lost);
    }
    let mut files: HashMap<Hash, Option<u64>> = HashMap::new();
    let mut trees: HashSet<Hash> = HashSet::new();
    match std::fs::read_dir(dir) {
        Ok(entries) => for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let Some((hash, kind)) = name.to_str().and_then(|n| n.split_once('.')).and_then(|(h, kind)| Some((h.parse().ok()?, kind))) else { continue };
            match kind {
                // It can go between the listing and this call, when it is evicted.
                "data" => { files.insert(hash, if sizes { entry.metadata().ok().map(|m| m.len()) } else { None }); }
                "obao4" => { trees.insert(hash); }
                _ => {}
            }
        },
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    Ok(copies.into_iter()
        .filter(|(h, size)| *size > IN_DATABASE && (needs_tree(*size) && !trees.contains(h) || match files.get(h) {
            None => true,
            Some(len) => len.is_some_and(|len| len != *size),
        }))
        .map(|(h, _)| h)
        .collect())
}

#[derive(Debug, PartialEq)]
pub(super) enum Check {
    Verified,
    Missing,
    Corrupt,
}

pub(super) async fn check(store: &Store, hash: Hash) -> Result<Check> {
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

/// Whether a blob is here in full and reads back as it should. Looks for the file first: after one
/// failed read the store answers every other with an error that does not say why.
pub(super) async fn intact(store: &Store, home: &std::path::Path, hash: Hash) -> Result<bool> {
    let BlobStatus::Complete { size } = store.blobs().status(hash).await? else { return Ok(false) };
    if !without_file(&home.join("blobs/data"), vec![(hash, size)], true)?.is_empty() {
        return Ok(false);
    }
    Ok(check(store, hash).await? == Check::Verified)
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
    fn copies_without_their_file_are_found() {
        let dir = std::env::temp_dir().join(format!("puddle-files-{:016x}", rand::random::<u64>()));
        let big = IN_DATABASE + 1;
        let [here, gone, short, small] = ["here", "gone", "short", "small"].map(Hash::new);
        let copies = [(here, big), (gone, big), (short, big), (small, IN_DATABASE)];
        // Many are looked up in another way than a few.
        for copies in [copies.to_vec(), copies.into_iter().chain((0..300).map(|i: u32| (Hash::new(i.to_le_bytes()), 1))).collect()] {
            // A folder that is gone holds nothing. One that cannot be read says nothing.
            assert_eq!(without_file(&dir, copies.clone(), true).unwrap(), [here, gone, short]);
            std::fs::create_dir_all(&dir).unwrap();
            for (hash, len) in [(here, big), (short, big - 1)] {
                std::fs::write(dir.join(format!("{}.data", hash.to_hex())), vec![0; len as usize]).unwrap();
            }
            assert_eq!(without_file(&dir, copies.clone(), false).unwrap(), [gone]);
            assert_eq!(without_file(&dir, copies.clone(), true).unwrap(), [gone, short]);
            std::fs::remove_dir_all(&dir).unwrap();
            std::fs::write(&dir, b"").unwrap();
            assert!(without_file(&dir, copies, true).is_err());
            std::fs::remove_file(&dir).unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn whole_copies_of_any_size_are_not_taken_for_lost() -> Result<()> {
        let home = std::env::temp_dir().join(format!("puddle-sizes-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&home)?;
        let store = open_store(&home, false).await?;
        let group = 16 << 10;
        let mut copies = Vec::new();
        for size in [1, group - 1, group, group + 1, 2 * group, 256 * group, 256 * group + 1, 257 * group, 257 * group + 1, 300 * group] {
            let hash = store.blobs().add_bytes(vec![size as u8; size]).with_named_tag(format!("blob/{size}")).await?.hash;
            copies.push((hash, size as u64));
        }
        store.sync_db().await?;
        let dir = home.join("blobs/data");
        assert_eq!(without_file(&dir, copies.clone(), true)?, []);
        let many: Vec<_> = copies.iter().copied().chain((0..300).map(|i: u32| (Hash::new(i.to_le_bytes()), 1))).collect();
        assert_eq!(without_file(&dir, many.clone(), true)?, []);
        let last = copies.last().unwrap().0;
        std::fs::remove_file(dir.join(format!("{}.obao4", last.to_hex())))?;
        assert_eq!(without_file(&dir, copies, false)?, [last]);
        assert_eq!(without_file(&dir, many, false)?, [last]);
        store.shutdown().await?;
        std::fs::remove_dir_all(&home)?;
        Ok(())
    }

    #[test]
    fn a_round_goes_on_after_a_restart_and_repeats() {
        let copies: Vec<_> = (0..20u8).map(|i| (Hash::new([i]), 1)).collect();
        let mut p = Progress::default();
        assert!(p.due(1000));
        let all = p.rest(copies.clone());
        let mut reference = copies.clone();
        reference.sort_by_key(|(h, _)| h.to_hex().to_string());
        assert_eq!(all, reference);
        p.after = Some(all[7].0.to_hex().to_string());
        let mut p: Progress = serde_json::from_slice(&serde_json::to_vec(&p).unwrap()).unwrap();
        assert!(p.due(2000) && p.started == 1000);
        CURSOR_CHECKS.with(|n| n.set(0));
        assert_eq!(p.rest(copies), all[8..]);
        assert!((1..=6).contains(&CURSOR_CHECKS.with(|n| n.get())));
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

    #[tokio::test(flavor = "multi_thread")]
    async fn repairs_a_damaged_and_missing_chunk_of_a_chunked_file() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("puddle-verify-chunk-{:016x}", rand::random::<u64>()));
        let (a_home, b_home) = (dir.join("alice"), dir.join("box"));
        std::fs::create_dir_all(&a_home)?;
        std::fs::create_dir_all(&b_home)?;
        let root = SecretKey::generate();
        let alice_cfg = Config::new(root.public(), "test".into(), "alice".into());
        let box_cfg = Config::new(root.public(), "test".into(), "box".into());
        let now = now_ms();
        let (mut log, _) = Log::create(&root, alice_cfg.as_device(), now)?;
        log.add(&root, box_cfg.as_device(), Role::Storage, now + 1)?;
        alice_cfg.init(&a_home, &log)?;
        box_cfg.init(&b_home, &log)?;

        let open = |home: PathBuf| async move {
            let work = crate::layout::work(&home)?;
            let set = Settings::new(home.clone(), work, RelayMode::Disabled, Discovery::default(), Default::default());
            let (_tx, mut stop) = watch::channel(false);
            start(Config::load_with(&home, None)?, set, &mut stop).await?.context("stopped")
        };

        let alice = open(a_home.clone()).await?;
        let mut loaded = Config::load_with(&b_home, None)?;
        loaded.peers = vec![alice.addr()];
        loaded.save(&b_home)?;
        let box_node = open(b_home.clone()).await?;

        // Create a 5 MiB chunked file on alice.
        let mut s = 17u64;
        let mut data = vec![0u8; (5 << 20) + 123];
        for b in &mut data {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            *b = s as u8;
        }
        std::fs::write(alice.set.work.join("big.bin"), &data)?;
        alice.import_now().await;
        alice.refresh_wanted().await;
        alice.rebuild();

        let body = match alice.tree.read().unwrap().find("big.bin").map(|n| n.kind.clone()) {
            Some(crate::index::Kind::File(f)) => f,
            _ => panic!("big.bin missing"),
        };
        assert!(body.is_chunked());
        let list = alice.chunk_list(&body).await?;
        let unique: Vec<Hash> = list.compact().into_iter().map(|(h, _)| h).collect();
        let expected_blobs = 1 + unique.len();
        assert!(unique.len() >= 3);

        let deadline = Instant::now() + Duration::from_secs(30);
        while {
            let b_st = box_node.state.read().unwrap();
            let a_st = alice.state.read().unwrap();
            !(b_st.blobs.get(&body.hash).is_some_and(|b| b.complete)
                && unique.iter().all(|h| b_st.blobs.get(h).is_some_and(|b| b.complete))
                && a_st.peers.get(&box_node.ep.id()).is_some_and(|p| p.complete.contains(&body.hash) && unique.iter().all(|h| p.complete.contains(h))))
        } {
            assert!(Instant::now() < deadline, "timed out waiting for box to hold all chunks");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // Corrupt one chunk on box.
        let victim = unique[1];
        let box_chunk_path = b_home.join("blobs/data").join(format!("{}.data", victim.to_hex()));
        let good_bytes = std::fs::read(&box_chunk_path)?;
        let mut bad_bytes = good_bytes.clone();
        bad_bytes[128] ^= 1;
        std::fs::write(&box_chunk_path, &bad_bytes)?;

        let report = box_node.verify(false).await;
        assert_eq!(report["ok"], false, "{report}");
        assert_eq!(report["corrupt"], 1, "{report}");
        assert_eq!(report["verified"], expected_blobs - 1, "{report}");
        assert_eq!(report["issues"], json!([{ "hash": victim.to_hex().to_string(), "status": "corrupt" }]));
        assert_eq!(box_node.status().damaged, 1);

        // Repair the corrupt chunk on box from alice. While somebody reads the old copy, the store
        // keeps that file open and would read the damage from it.
        let mut reading = box_node.store.blobs().export_ranges(victim, 0..).stream();
        reading.next().await.context("nothing to read")?;
        let done = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            drop(reading);
        });
        let repaired = box_node.verify(true).await;
        done.await?;
        assert_eq!(repaired["ok"], true, "{repaired}");
        assert_eq!(repaired["repaired"], 1, "{repaired}");
        assert_eq!(repaired["verified"], expected_blobs, "{repaired}");
        assert_eq!(box_node.status().damaged, 0);
        assert_eq!(std::fs::read(&box_chunk_path)?, good_bytes);

        // Wait for alice to see box's repaired copy again, then delete a chunk on alice and repair it from box.
        let deadline = Instant::now() + Duration::from_secs(20);
        while !alice.state.read().unwrap().peers.get(&box_node.ep.id()).is_some_and(|p| p.complete.contains(&victim)) {
            assert!(Instant::now() < deadline, "alice did not see box's repaired chunk");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let alice_chunk_path = a_home.join("blobs/data").join(format!("{}.data", victim.to_hex()));
        std::fs::remove_file(&alice_chunk_path)?;
        let report = alice.verify(false).await;
        assert_eq!(report["ok"], false, "{report}");
        assert_eq!(report["issues"].as_array().unwrap().len(), 1, "{report}");
        assert_eq!(report["issues"][0]["hash"], victim.to_hex().to_string());
        let repaired = alice.verify(true).await;
        assert_eq!(repaired["ok"], true, "{repaired}");
        assert_eq!(repaired["repaired"], 1, "{repaired}");
        assert_eq!(repaired["verified"], expected_blobs, "{repaired}");
        assert_eq!(alice.read(&body, 0..body.len()).await?, data);

        // A listing is a claim. Only a device that can show the copy lets others drop theirs.
        let box_id = box_node.ep.id();
        let (holders, wanted) = (HashSet::from([box_id]), [victim]);
        let ask = || alice.prove(&wanted, false, false, &holders, 1);
        assert!(ask().await.get(&victim).is_some_and(|ids| ids.contains(&box_id)));
        std::fs::remove_file(&box_chunk_path)?;
        assert!(box_node.state.read().unwrap().blobs[&victim].complete, "nobody noticed yet");
        // The store can show a deleted file while it has it open.
        let deadline = Instant::now() + Duration::from_secs(20);
        while !ask().await.is_empty() {
            assert!(Instant::now() < deadline, "the box still shows a file that is gone");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(alice.doubted.lock().unwrap().contains_key(&(box_id, victim)));
        assert_eq!(box_node.without_file(vec![(victim, good_bytes.len() as u64)], false).await, [victim]);

        alice.stop(Instant::now() + Duration::from_secs(2)).await;
        box_node.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(&dir).ok();
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_editor_does_not_leave_with_changes_nobody_else_can_name() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("puddle-left-{:016x}", rand::random::<u64>()));
        let (a_home, b_home, c_home) = (dir.join("alice"), dir.join("box"), dir.join("bob"));
        for h in [&a_home, &b_home, &c_home] { std::fs::create_dir_all(h)?; }
        let root = SecretKey::generate();
        let alice_cfg = Config::new(root.public(), "test".into(), "alice".into());
        let box_cfg = Config::new(root.public(), "test".into(), "box".into());
        let bob_cfg = Config::new(root.public(), "test".into(), "bob".into());
        let now = now_ms();
        let (mut log, key) = Log::create(&root, alice_cfg.as_device(), now)?;
        let ring = Ring::from([(crate::members::key_id(&key), key)]);
        log.add(&root, box_cfg.as_device(), Role::Storage, now + 1)?;
        log.add(&root, bob_cfg.as_device(), Role::Editor, now + 2)?;
        log.grant(&root, bob_cfg.key().public(), &ring, now + 3)?;
        alice_cfg.init(&a_home, &log)?;
        box_cfg.init(&b_home, &log)?;
        bob_cfg.init(&c_home, &log)?;

        let open = |home: PathBuf| async move {
            let work = crate::layout::work(&home)?;
            let set = Settings::new(home.clone(), work, RelayMode::Disabled, Discovery::default(), Default::default());
            let (_tx, mut stop) = watch::channel(false);
            start(Config::load_with(&home, None)?, set, &mut stop).await?.context("stopped")
        };
        let alice = open(a_home.clone()).await?;
        let mut loaded = Config::load_with(&b_home, None)?;
        loaded.peers = vec![alice.addr()];
        loaded.save(&b_home)?;
        let box_node = open(b_home.clone()).await?;

        // Alice is set to Unstable, as a laptop is: her copies leave once the storage device has them.
        alice.set_offload(true)?;
        let mut data = vec![0u8; 300 << 10];
        let mut s = 5u64;
        for b in &mut data { s ^= s << 13; s ^= s >> 7; s ^= s << 17; *b = s as u8; }
        std::fs::write(alice.set.work.join("thesis.doc"), &data)?;
        alice.import_now().await;
        alice.refresh_wanted().await;
        alice.rebuild();
        let hash = {
            let st = alice.state.read().unwrap();
            let Body::File(f) = &st.index.records["thesis.doc"].heads[0].body else { panic!("not a file") };
            f.hash
        };
        let deadline = Instant::now() + Duration::from_secs(40);
        while !(box_node.state.read().unwrap().blobs.get(&hash).is_some_and(|b| b.complete)
            && alice.state.read().unwrap().peers.get(&box_node.ep.id()).is_some_and(|p| p.online() && p.complete.contains(&hash)))
        {
            assert!(Instant::now() < deadline, "the storage device did not copy the file");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // The storage device has the contents, but only alice can name them.
        let mut status = alice.fresh_status();
        status.unindexed = alice.unshared().await?;
        assert_eq!((status.only_here, status.last_copies), (0, 0));
        status.unmerged = alice.unmerged().await;
        assert_eq!(status.unmerged, 1);
        assert!(crate::leave::risks(&status).is_some());

        // Bob, who has the key, comes online and merges the list.
        let mut loaded = Config::load_with(&c_home, None)?;
        loaded.peers = vec![alice.addr(), box_node.addr()];
        loaded.save(&c_home)?;
        let bob = open(c_home.clone()).await?;
        let deadline = Instant::now() + Duration::from_secs(40);
        while alice.unmerged().await != 0 {
            assert!(Instant::now() < deadline, "bob did not publish what alice wrote");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(bob.state.read().unwrap().index.records.contains_key("thesis.doc"));

        // A change that bob has not seen stands in the way again.
        bob.stop(Instant::now() + Duration::from_secs(2)).await;
        alice.edit(|index, me, now| index.write("thesis.doc", me, Body::Deleted, now, now));
        assert_eq!(alice.unmerged().await, 1);

        alice.stop(Instant::now() + Duration::from_secs(2)).await;
        box_node.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(&dir).ok();
        Ok(())
    }
}
