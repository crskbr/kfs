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

#[derive(Serialize, Deserialize)]
struct Saved {
    key: KeyId,
    /// Sealed like the buckets of the published list.
    parts: Vec<Vec<u8>>,
}

fn copy_path(home: &std::path::Path) -> PathBuf {
    home.join("filelist.bin")
}

fn restored_path(home: &std::path::Path) -> PathBuf {
    home.join("filelist-restored.json")
}

fn save(home: &std::path::Path, key: KeyId, pool_key: &Key, parts: Vec<Option<Vec<u8>>>) -> Result<()> {
    let listing = listing_key(pool_key);
    let parts = parts.into_iter().flatten().map(|p| crypto::seal_bytes(&listing, b"copy", &p)).collect();
    let mut bytes = postcard::to_stdvec(&Saved { key, parts })?;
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
    let key = listing_key(ring.get(&saved.key).context("the key of the copy of the file list is missing")?);
    let mut index = Index::default();
    for part in saved.parts {
        for (path, record) in Index::decode(&crypto::open_bytes(&key, b"copy", &part)?)? {
            index.merge(&path, &record);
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
    let (mut index, mut older, mut found) = (Index::default(), Vec::new(), false);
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
                for (path, record) in Index::decode(&part)? {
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
    write_durable(&restored_path(home), &serde_json::to_vec(&now_ms())?)?;
    std::fs::remove_file(home.join("life.json")).ok();
    write_slot(home)
}

/// Whether blobs here that the list does not name may belong to changes that it is missing.
pub(super) fn keep_unknown(home: &std::path::Path) -> bool {
    match std::fs::read(restored_path(home)) {
        Ok(bytes) => serde_json::from_slice::<u64>(&bytes).is_ok_and(|at| now_ms().abs_diff(at) < KEEP_UNKNOWN),
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

fn database(home: &std::path::Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(home.join("blobs/blobs.db")).ok().map(|m| m.ino())
}

/// The database that is open, to notice when somebody deletes or replaces it.
#[derive(Default)]
pub(super) struct Copied {
    /// The generation in the copy, and when it was written.
    last: Mutex<Option<(u64, KeyId, Instant)>>,
    database: std::sync::OnceLock<Option<u64>>,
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

    /// Write the copy if the list changed since. Without `now`, at most once in `EVERY`.
    pub(super) async fn copy_list(&self, now: bool) -> Result<()> {
        let Some((id, key)) = self.pool_key().filter(|_| !self.set.transient) else { return Ok(()) };
        let (generation, parts) = {
            let st = self.state.read().unwrap();
            if let Some((generation, key, at)) = *self.copied.last.lock().unwrap()
                && ((generation, key) == (st.generation, id) || !now && at.elapsed() < EVERY)
            {
                return Ok(());
            }
            (st.generation, st.index.encode(st.index.buckets()))
        };
        let home = self.set.home.clone();
        self.tasks.blocking(move || save(&home, id, &key, parts)).await??;
        *self.copied.last.lock().unwrap() = Some((generation, id, Instant::now()));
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
        save(&home, id, &key, old.encode(2))?;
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
        save(&home, id, &key, Index::default().encode(1))?;
        assert!(load_list(&store, &home, &ring).await?.restored);
        store.shutdown().await?;
        std::fs::remove_dir_all(&home)?;
        Ok(())
    }

    #[test]
    fn a_restored_list_counts_writes_under_a_new_name_and_keeps_unknown_files() {
        let home = temp();
        let slot = write_slot(&home).unwrap();
        assert!(!keep_unknown(&home));
        assert_ne!(mark_restored(&home).unwrap(), slot);
        assert!(keep_unknown(&home));
        std::fs::write(restored_path(&home), serde_json::to_vec(&(now_ms() - KEEP_UNKNOWN - 1)).unwrap()).unwrap();
        assert!(!keep_unknown(&home));
        std::fs::remove_dir_all(&home).unwrap();
    }
}
