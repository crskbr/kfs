// SPDX-License-Identifier: MPL-2.0
//! A second copy of the file list, beside the blob store and not in it. The list has the key of
//! every file, so without it the encrypted files are worthless. In a pool with one device
//! nobody else has it.
use super::*;
use iroh_blobs::api::blobs::BlobStatus;
use verify::intact;

/// How long a change may be missing from the copy. Writing it costs as much as the whole list.
const EVERY: Duration = Duration::from_secs(10 * 60);
/// After the list came from the copy: how long files that it does not name are kept.
const KEEP_UNKNOWN: u64 = 30 * 24 * 60 * 60 * 1000;

/// How long to wait for others to say which list this device announced last, once they are there.
const LAST_LIST_ASK: Duration = Duration::from_secs(15);
/// And how long for that list itself, which may be large.
const LAST_LIST_READ: Duration = Duration::from_secs(10 * 60);
/// How many of its own announcements a device looks into after a restore.
const MAX_NAMED: usize = 8;
/// How often to tell a device what it announced last.
const TELL_AGAIN: Duration = Duration::from_secs(5);

#[derive(Serialize, Deserialize)]
struct Saved {
    key: KeyId,
    /// Sealed like the buckets of the published lists.
    parts: Vec<Vec<u8>>,
    older: Vec<Vec<u8>>,
}

fn copy_path(home: &std::path::Path) -> PathBuf {
    home.join("filelist.bin")
}

fn restored_path(home: &std::path::Path) -> PathBuf {
    home.join("filelist-restored.json")
}

/// There until this device has the list that it announced last, or gave up waiting for it.
fn recovering_path(home: &std::path::Path) -> PathBuf {
    home.join("filelist-recovering")
}

fn save(home: &std::path::Path, key: KeyId, pool_key: &Key, parts: Vec<Option<Vec<u8>>>, older: Option<Vec<Option<Vec<u8>>>>) -> Result<()> {
    let listing = listing_key(pool_key);
    let seal = |parts: Vec<Option<Vec<u8>>>, name: &[u8]| parts.into_iter().flatten().map(|p| crypto::seal_bytes(&listing, name, &p)).collect();
    let (parts, older) = (seal(parts, b"copy"), seal(older.unwrap_or_default(), b"copy of history"));
    let mut bytes = postcard::to_stdvec(&Saved { key, parts, older })?;
    bytes.extend_from_slice(blake3::hash(&bytes).as_bytes());
    write_durable(&copy_path(home), &bytes)
}

fn load(home: &std::path::Path, ring: &Ring) -> Result<Option<Index>> {
    let bytes = match std::fs::read(copy_path(home)) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).context("reading the copy of the file list"),
    };
    let (body, digest) = bytes.split_last_chunk::<32>().context("the copy of the file list is damaged")?;
    ensure!(blake3::hash(body).as_bytes() == digest, "the copy of the file list is damaged");
    let saved: Saved = postcard::from_bytes(body)?;
    // Of a pool that was here before, if an older puddle left that.
    let Some(key) = ring.get(&saved.key).map(listing_key) else { return Ok(None) };
    let (mut index, now) = (Index::default(), now_ms());
    for part in saved.parts {
        for (path, record) in Index::decode_own(&crypto::open_bytes(&key, b"copy", &part)?, now)? {
            index.merge(&path, &record);
        }
    }
    for part in saved.older {
        for (path, past) in Index::decode_older(&crypto::open_bytes(&key, b"copy of history", &part)?)? {
            index.merge_past(&path, past);
        }
    }
    Ok(Some(index))
}

/// Whether a part of the published list is gone or damaged. An error says nothing about that, so
/// that one that passes is never taken for a loss.
async fn lost(store: &Store, home: &std::path::Path) -> Result<bool> {
    let root = match saved_index(home) {
        Ok(Some((_, root))) => root,
        Ok(None) => return Ok(true),
        Err(e) if e.downcast_ref::<std::io::Error>().is_some() => return Err(e),
        Err(_) => return Ok(true),
    };
    if !intact(store, home, root).await? {
        return Ok(true);
    }
    let root: Root = wire::read(&store.blobs().get_bytes(root).await?)?;
    for hash in root.buckets.into_iter().flatten() {
        if !intact(store, home, hash).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Every part of this device's lists that is still in the store and can be read, also without the
/// root that names them. None if there is none.
async fn salvage(store: &Store, home: &std::path::Path, ring: &Ring) -> Result<Option<Index>> {
    let (mut index, mut older, mut found, now) = (Index::default(), Vec::new(), false, now_ms());
    let mut tags = std::pin::pin!(store.tags().list_prefix("own/").await?);
    while let Some(tag) = tags.next().await {
        let hash = tag?.hash;
        if !matches!(store.blobs().status(hash).await?, BlobStatus::Complete { size } if size <= wire::MAX_BUCKET)
            || !intact(store, home, hash).await?
        {
            continue;
        }
        let bytes = store.blobs().get_bytes(hash).await?;
        for key in ring.values().map(listing_key) {
            if let Ok(part) = crypto::open_bytes(&key, b"index", &bytes) {
                for (path, record) in Index::decode_own(&part, now)? {
                    index.merge(&path, &record);
                }
                found = true;
            } else if let Ok(part) = crypto::open_bytes(&key, b"history", &bytes) {
                older.extend(Index::decode_older(&part)?);
            }
        }
    }
    for (path, past) in older {
        index.merge_past(&path, past);
    }
    Ok(found.then_some(index))
}

pub(super) struct Loaded {
    pub index: Index,
    /// Buckets that are already in it.
    pub merged: HashSet<Hash>,
    /// It came from the copy, so changes of the last minutes may be missing.
    pub restored: bool,
}

/// The file list this device saved last. If that is gone, what is left of it and the copy.
pub(super) async fn load_list(store: &Store, home: &std::path::Path, ring: &Ring) -> Result<Loaded> {
    let none = saved_index(home).is_ok_and(|i| i.is_none());
    let error = match load_index(store, home, ring).await {
        Ok((index, merged)) if !none => return Ok(Loaded { index, merged, restored: false }),
        Ok(_) => anyhow::anyhow!("index.json is missing"),
        Err(e) => e,
    };
    if !lost(store, home).await? {
        return Err(error);
    }
    let left = salvage(store, home, ring).await?;
    let copy = match load(home, ring) {
        Ok(copy) => copy,
        // Parts of the list do not make up for it.
        Err(e) => return Err(error.context(format!("{e:#}"))),
    };
    let index = match (left, copy) {
        // A new pool has neither.
        (None, None) if none => return Ok(Loaded { index: Index::default(), merged: HashSet::new(), restored: false }),
        (_, None) if !none => return Err(error),
        (Some(index), None) | (None, Some(index)) => index,
        (Some(mut index), Some(copy)) => {
            for (path, record) in &copy.records {
                index.merge(path, record);
            }
            index
        }
        (None, None) => unreachable!("covered by the first two"),
    };
    tracing::warn!("the file list was damaged or deleted ({error:#}); using what is left of it. Changes of the last minutes may be missing until another device sends them");
    Ok(Loaded { index, merged: HashSet::new(), restored: true })
}

/// Remember that the list came from the copy. Returns the new name for counting writes: numbers
/// used since the copy was made must not be used again.
pub(super) fn mark_restored(home: &std::path::Path) -> Result<u64> {
    write_durable(&recovering_path(home), b"")?;
    write_durable(&restored_path(home), &serde_json::to_vec(&now_ms())?)?;
    std::fs::remove_file(home.join("life.json")).ok();
    write_slot(home)
}

/// Whether a restore was not finished, also by a run before this one.
pub(super) fn unfinished(home: &std::path::Path) -> bool {
    // An error is no proof that it was.
    recovering_path(home).try_exists().unwrap_or(true)
}

/// Until when blobs here that the list does not name may belong to changes that it is missing.
/// `built` is when this puddle was. A clock that is behind it was not set yet.
pub(super) fn keep_unknown(home: &std::path::Path, now: u64, built: u64) -> Option<u64> {
    let at = match std::fs::read(restored_path(home)) {
        Ok(bytes) => serde_json::from_slice::<u64>(&bytes).unwrap_or(now),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => now,
    };
    if at < built {
        // The time starts once it is known. Until the next start, nothing tells when that is.
        if now < built { return Some(u64::MAX) }
        if let Err(e) = write_durable(&restored_path(home), &serde_json::to_vec(&now).expect("a number")) {
            tracing::warn!("saving when the file list was restored: {e:#}");
        }
        return Some(now + KEEP_UNKNOWN);
    }
    // Not for longer because of a clock that was ahead.
    Some(at.min(now) + KEEP_UNKNOWN)
}

fn database(home: &std::path::Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(home.join("blobs/blobs.db")).ok().map(|m| m.ino())
}

/// The database that is open, to notice when somebody deletes or replaces it.
#[derive(Default)]
pub(super) struct Copied {
    /// The generation in the copy, and when it was written.
    pub(super) last: Mutex<Option<(u64, KeyId, Instant)>>,
    database: std::sync::OnceLock<Option<u64>>,
    /// The list came from the copy, and others may still have the one this device announced last.
    recover: Mutex<Option<Recover>>,
    /// One at a time reads it.
    reading: tokio::sync::Mutex<()>,
    /// What this device announced last as wanted, for the next announcement.
    wanted: Mutex<Option<(Hash, HashMap<Hash, u64>)>>,
    /// When others were told what they announced last.
    told: Mutex<HashMap<EndpointId, Instant>>,
}

#[derive(Default)]
struct Recover {
    /// When a device was first there to ask, and when one came last.
    met: Option<(Instant, Instant)>,
    /// When one first named a list.
    heard: Option<Instant>,
    /// Own announcements by time, and who has them.
    named: BTreeMap<u64, (Announcement, HashSet<EndpointId>)>,
    /// The time in the newest one that was read.
    read: Option<u64>,
}

impl Recover {
    fn name(&mut self, a: Announcement, via: Vec<EndpointId>) {
        self.heard.get_or_insert_with(Instant::now);
        self.named.entry(a.seq).or_insert_with(|| (a, HashSet::new())).1.extend(via);
        while self.named.len() > MAX_NAMED { self.named.pop_first(); }
    }

    /// The announcements newer than what was read, the newest first.
    fn unread(&self) -> Vec<(Announcement, Vec<EndpointId>)> {
        self.named.iter().rev().filter(|(seq, _)| self.read.is_none_or(|read| **seq > read))
            .map(|(_, (a, via))| (a.clone(), via.iter().copied().collect())).collect()
    }
}

impl Copied {
    pub(super) fn recover(&self) {
        *self.recover.lock().unwrap() = Some(Recover::default());
    }

    #[cfg(test)]
    pub(super) fn recovered(&self) {
        *self.recover.lock().unwrap() = None;
    }

    pub(super) fn met(&self) {
        if let Some(r) = self.recover.lock().unwrap().as_mut() {
            let now = Instant::now();
            r.met.get_or_insert((now, now)).1 = now;
        }
    }

    /// Whether to wait for the last list before announcing a new one. Without a device to hear
    /// it there is no hurry. One that is there says at once what it knows of this device.
    pub(super) fn recovering(&self) -> bool {
        let mut recover = self.recover.lock().unwrap();
        if recover.as_ref().is_some_and(|r| match r.heard {
            Some(at) => at.elapsed() > LAST_LIST_READ,
            // The one that came last may be the one that has it.
            None => r.met.is_some_and(|(first, last)| last.elapsed() > LAST_LIST_ASK || first.elapsed() > LAST_LIST_READ),
        }) {
            *recover = None;
        }
        recover.is_some()
    }

    /// Whether to tell this device again what it announced last.
    pub(super) fn may_tell(&self, id: EndpointId) -> bool {
        let mut told = self.told.lock().unwrap();
        told.retain(|_, at| at.elapsed() < TELL_AGAIN);
        told.insert(id, Instant::now()).is_none()
    }
}

impl Core {
    pub(super) fn remember_database(&self) {
        self.copied.database.set(database(&self.set.home)).ok();
    }

    /// Whether the database of the blob store was deleted while this pool runs. The process still
    /// has the old one open and would go on writing to it, but all of that is gone at the end.
    pub fn store_gone(&self) -> bool {
        self.copied.database.get().is_some_and(|was| was.is_some() && *was != database(&self.set.home))
    }

    /// Read the lists this device announced last from the members that still have them, the newest
    /// first. Whoever names an older one, by mistake or not, does not end the wait for the newest.
    pub(super) async fn recover_own(self: &Arc<Self>, a: Announcement, via: Vec<EndpointId>) {
        if a.index.is_none() { return }
        {
            let mut recover = self.copied.recover.lock().unwrap();
            let Some(r) = recover.as_mut() else { return };
            r.name(a, via);
        }
        let Ok(_one) = self.copied.reading.try_lock() else { return };
        let mut settled = false;
        while self.copied.recovering() {
            let unread: Vec<_> = {
                let mut recover = self.copied.recover.lock().unwrap();
                let Some(r) = recover.as_ref() else { return };
                let unread = r.unread();
                if unread.is_empty() && settled {
                    *recover = None;
                    break;
                }
                unread
            };
            // Another device may name a newer one.
            settled = unread.is_empty();
            for (a, via) in unread {
                match self.read_own(&a, &via).await {
                    Ok(()) => {
                        if let Some(r) = self.copied.recover.lock().unwrap().as_mut() { r.read = Some(a.seq); }
                        tracing::info!("read a file list that this device announced before, from another device");
                        break;
                    }
                    Err(e) => tracing::debug!("a list that this device announced is unavailable: {e:#}"),
                }
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
        self.publish.notify_one();
    }

    async fn read_own(self: &Arc<Self>, a: &Announcement, via: &[EndpointId]) -> Result<()> {
        let (id, index) = a.index.context("it had none")?;
        let key = self.members.read().unwrap().ring.get(&id).map(listing_key).context("its key is missing")?;
        let now = now_ms();
        for part in self.own_parts(index, via).await? {
            self.merge_index(self.ep.id(), part.0, Index::decode_own(&crypto::open_bytes(&key, b"index", &part.1)?, now)?);
        }
        if let Some(older) = a.older {
            for part in self.own_parts(older, via).await? {
                self.merge_older(part.0, Index::decode_older(&crypto::open_bytes(&key, b"history", &part.1)?)?);
            }
        }
        if let Some(wanted) = a.wanted {
            let mut blobs = HashMap::new();
            for part in self.own_parts(wanted, via).await? {
                blobs.extend(wire::read_wanted(&part.1)?.0);
            }
            // Until the chunk lists are read again, only this names the chunks of those files.
            *self.copied.wanted.lock().unwrap() = Some((wanted, blobs));
        }
        self.refresh_wanted().await;
        Ok(())
    }

    /// The restored list is saved with all that could be read, so a restart need not ask again.
    pub(super) fn recovered(&self) {
        if let Err(e) = std::fs::remove_file(recovering_path(&self.set.home))
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!("removing the mark of an unfinished restore: {e}");
        }
    }

    /// Have the next list of what is wanted take in what this device said before it lost its own.
    /// Returns whether there was anything, which then has to be stored here.
    pub(super) fn recall_wanted(&self, last: &mut Published) -> bool {
        let Some((hash, blobs)) = self.copied.wanted.lock().unwrap().take() else { return false };
        match &mut last.wanted {
            Some(w) => {
                w.blobs.extend(blobs);
                w.past = None;
            }
            None => last.wanted = Some(Wanted { blobs, past: None, hash }),
        }
        last.wanted_state = None;
        true
    }

    async fn own_parts(&self, root: Hash, via: &[EndpointId]) -> Result<Vec<(Hash, Vec<u8>)>> {
        let root: Root = wire::read(&self.swarm.fetch_small(root, via, MAX_ROOT).await?)?;
        ensure!(root.valid(), "malformed listing");
        n0_future::stream::iter(root.buckets.into_iter().flatten())
            .map(|h| async move { Ok((h, self.swarm.fetch_small(h, via, MAX_BUCKET).await?)) })
            .buffered_unordered(16)
            .try_collect().await
    }

    /// Write the copy if the list changed since. Without `now`, at most once in `EVERY`, and only
    /// once what others dropped from it without a history is saved. It does not wait for the list
    /// itself to be saved, which is hardly ever up to date while many files are added.
    pub(super) async fn copy_list(&self, now: bool) -> Result<()> {
        let Some((id, key)) = self.pool_key().filter(|_| !self.set.transient) else { return Ok(()) };
        let (generation, parts, older) = {
            let st = self.state.read().unwrap();
            if !now && !st.spared.is_saved() { return Ok(()) }
            if let Some((generation, key, at)) = *self.copied.last.lock().unwrap()
                && ((generation, key) == (st.generation, id) || !now && at.elapsed() < EVERY)
            {
                return Ok(());
            }
            (st.generation, st.index.parts(), st.index.encode_older())
        };
        let home = self.set.home.clone();
        self.tasks.blocking(move || save(&home, id, &key, parts, older)).await??;
        *self.copied.last.lock().unwrap() = Some((generation, id, Instant::now()));
        self.settle_spared(generation);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("puddle-list-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn list(names: &[&str]) -> Index {
        let (mut index, me) = (Index { slot: Some(7), ..Default::default() }, SecretKey::generate().public());
        for name in names {
            let body = FileBody::new(Hash::new(name), 1, [0; 32], *blake3::hash(name.as_bytes()).as_bytes(), false);
            index.write(name, me, Body::File(body), 1, now_ms());
        }
        index
    }

    /// Publishes `index` the way a pool does, in buckets larger than what the database holds.
    async fn publish(store: &Store, home: &std::path::Path, id: KeyId, key: &Key, index: &Index) -> Vec<Hash> {
        let mut root = Root { buckets: Vec::new() };
        for part in index.encode(2) {
            root.buckets.push(match part {
                Some(p) => {
                    let sealed = crypto::seal_bytes(&listing_key(key), b"index", &p);
                    Some(store.blobs().add_bytes(sealed).with_named_tag(format!("own/{}", root.buckets.len())).await.unwrap().hash)
                }
                None => None,
            });
        }
        let parts = root.buckets.iter().flatten().copied().collect();
        let hash = store.blobs().add_bytes(postcard::to_stdvec(&root).unwrap()).with_named_tag("own/root").await.unwrap().hash;
        save_index(store, home, id, hash, None).await.unwrap();
        parts
    }

    #[test]
    fn an_old_announcement_does_not_stand_in_for_the_newest() {
        let key = SecretKey::generate();
        let named = |seq| Announcement::new(EndpointAddr::new(key.public()), seq, Hash::new(b"log"), Hash::new(b"holds"));
        let seqs = |r: &Recover| r.unread().iter().map(|(a, _)| a.seq).collect::<Vec<_>>();
        let (one, two) = (SecretKey::generate().public(), SecretKey::generate().public());
        let mut r = Recover::default();
        r.name(named(5), vec![one]);
        r.read = Some(5);
        r.name(named(3), vec![one]);
        assert!(seqs(&r).is_empty());
        r.name(named(9), vec![one]);
        r.name(named(7), vec![one]);
        r.name(named(9), vec![two]);
        assert_eq!(seqs(&r), [9, 7]);
        assert_eq!(r.unread()[0].1.len(), 2, "both are asked");
        for seq in 10..40 { r.name(named(seq), vec![one]); }
        assert_eq!(seqs(&r), (40 - MAX_NAMED as u64..40).rev().collect::<Vec<_>>());
    }

    #[test]
    fn the_wait_starts_again_with_each_device_until_one_names_a_list() {
        let ago = |s| Instant::now().checked_sub(Duration::from_secs(s)).unwrap();
        let wait = |met, heard| {
            let c = Copied::default();
            *c.recover.lock().unwrap() = Some(Recover { met, heard, ..Default::default() });
            c.recovering()
        };
        assert!(wait(None, None), "nobody is there to hear it");
        assert!(wait(Some((ago(60), ago(3))), None), "the last one may have it");
        assert!(!wait(Some((ago(60), ago(16))), None));
        assert!(!wait(Some((ago(601), ago(3))), None), "not for good");
        assert!(wait(Some((ago(60), ago(60))), Some(ago(50))));
        assert!(!wait(Some((ago(700), ago(700))), Some(ago(601))));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_lost_list_comes_back_from_the_copy() -> Result<()> {
        let home = temp();
        let (id, key): (KeyId, Key) = ([1; 16].into(), [2; 32]);
        let ring: Ring = [(id, key)].into_iter().collect();
        let names: Vec<String> = (0..600).map(|i| format!("file-{i:04}")).collect();
        let old = list(&names[..599].iter().map(String::as_str).collect::<Vec<_>>());
        let mut new = old.clone();
        for (path, record) in list(&[names[599].as_str()]).records { new.merge(&path, &record); }

        let store = open_store(&home, false).await?;
        assert!(!load_list(&store, &home, &ring).await?.restored, "a new pool has no list");
        let parts = publish(&store, &home, id, &key, &new).await;
        save(&home, id, &key, old.encode(2), old.encode_older())?;
        let loaded = load_list(&store, &home, &ring).await?;
        assert!(!loaded.restored && loaded.index.records == new.records, "the copy is only a fallback");

        // Without the key, nothing is wrong with the list, and the copy must not hide that.
        assert!(load_list(&store, &home, &Ring::default()).await.is_err());

        store.sync_db().await?;
        store.shutdown().await?;
        let file = home.join("blobs/data").join(format!("{}.data", parts[0].to_hex()));
        std::fs::remove_file(&file).context("a bucket has to be a file of its own in this test")?;
        let store = open_store(&home, false).await?;
        let loaded = load_list(&store, &home, &ring).await?;
        assert!(loaded.restored);
        // Everything in the copy, and what the other bucket had besides.
        assert!(old.records.iter().all(|(p, r)| loaded.index.records.get(p) == Some(r)));
        store.shutdown().await?;

        std::fs::remove_dir_all(home.join("blobs"))?;
        let store = open_store(&home, false).await?;
        let loaded = load_list(&store, &home, &ring).await?;
        assert!(loaded.restored && loaded.index.records == old.records);
        std::fs::remove_file(home.join("index.json"))?;
        assert!(load_list(&store, &home, &ring).await?.restored, "a missing index.json is not a new pool");
        // Not without the copy either, while the parts of the list are there.
        std::fs::rename(copy_path(&home), home.join("away"))?;
        assert!(!load_list(&store, &home, &ring).await?.restored, "nothing is left of it");
        publish(&store, &home, id, &key, &new).await;
        std::fs::remove_file(home.join("index.json"))?;
        let loaded = load_list(&store, &home, &ring).await?;
        assert!(loaded.restored && loaded.index.records == new.records);
        assert!(!load_list(&store, &home, &Ring::default()).await?.restored, "a storage device has no list");
        std::fs::rename(home.join("away"), copy_path(&home))?;

        // A damaged copy is no list. The pool must not go on with an empty one.
        publish(&store, &home, id, &key, &new).await;
        store.sync_db().await?;
        store.shutdown().await?;
        std::fs::remove_dir_all(home.join("blobs"))?;
        let store = open_store(&home, false).await?;
        let mut bytes = std::fs::read(copy_path(&home))?;
        bytes[40] ^= 1;
        std::fs::write(copy_path(&home), bytes)?;
        assert!(load_list(&store, &home, &ring).await.is_err());
        std::fs::remove_file(copy_path(&home))?;
        assert!(load_list(&store, &home, &ring).await.is_err());
        // A device that had just joined, and knew of no files yet.
        save(&home, id, &key, Index::default().encode(1), None)?;
        assert!(load_list(&store, &home, &ring).await?.restored);
        store.shutdown().await?;
        std::fs::remove_dir_all(&home)?;
        Ok(())
    }

    #[test]
    fn a_restored_list_counts_writes_under_a_new_name_and_keeps_unknown_files() {
        let home = temp();
        let slot = write_slot(&home).unwrap();
        let now = now_ms();
        assert!(keep_unknown(&home, now, 0).is_none());
        assert_ne!(mark_restored(&home).unwrap(), slot);
        assert!(keep_unknown(&home, now, 0).unwrap() > now + KEEP_UNKNOWN / 2);
        for (at, kept) in [(now - KEEP_UNKNOWN - 1, false), (u64::MAX, true)] {
            std::fs::write(restored_path(&home), serde_json::to_vec(&at).unwrap()).unwrap();
            assert_eq!(keep_unknown(&home, now, 0).unwrap() > now, kept);
        }
        // Restored with a clock that was not set: the time starts when that is right.
        let built = now - 2 * KEEP_UNKNOWN;
        std::fs::write(restored_path(&home), b"1000").unwrap();
        assert!(keep_unknown(&home, 2000, built).unwrap() > now);
        assert_eq!(keep_unknown(&home, now, built).unwrap(), now + KEEP_UNKNOWN);
        assert_eq!(keep_unknown(&home, now + 5, built).unwrap(), now + KEEP_UNKNOWN, "and only once");
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_copy_with_records_over_the_limits_loses_no_file() {
        let home = temp();
        let (id, key): (KeyId, Key) = ([1; 16].into(), [2; 32]);
        let mut index = list(&["f"]);
        let head = index.records["f"].heads[0].clone();
        // An earlier version could save this.
        index.records.get_mut("f").unwrap().heads = (0..1500u64).map(|i| {
            let body = FileBody::new(Hash::new(i.to_le_bytes()), 1, [0; 32], *blake3::hash(&i.to_le_bytes()).as_bytes(), false);
            crate::index::Head { vv: crate::index::Vv::from([(i + 1, 1)]), body: Body::File(body), ..head.clone() }
        }).collect();
        save(&home, id, &key, index.encode(1), None).unwrap();
        let loaded = load(&home, &[(id, key)].into_iter().collect()).unwrap().unwrap();
        assert_eq!(loaded.wanted(), index.wanted());
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn the_copy_has_the_long_history_and_is_not_taken_from_another_pool() {
        let home = temp();
        let (id, key): (KeyId, Key) = ([1; 16].into(), [2; 32]);
        let (mut index, me) = (Index { slot: Some(7), ..Default::default() }, SecretKey::generate().public());
        for i in 0..100u64 {
            let body = FileBody::new(Hash::new(i.to_le_bytes()), 1, [0; 32], [i as u8; 32], false);
            index.write("f", me, Body::File(body), 1, now_ms() + i * 3_600_000);
        }
        assert!(index.encode_older().is_some());
        save(&home, id, &key, index.encode(1), index.encode_older()).unwrap();
        let ring: Ring = [(id, key)].into_iter().collect();
        assert_eq!(load(&home, &ring).unwrap().unwrap().records, index.records);
        assert!(load(&home, &Ring::default()).unwrap().is_none());
        std::fs::remove_dir_all(&home).unwrap();
    }
}
