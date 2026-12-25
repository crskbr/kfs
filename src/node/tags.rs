//! Private-pool snapshots. Only the daemon touches the blob store.
use super::*;
use anyhow::ensure;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
};

#[derive(Default, Clone, Serialize, Deserialize)]
pub(super) struct Versions {
    pub local: BTreeMap<String, Hash>,
    active: Option<(String, Hash)>,
    #[serde(skip)]
    pub pinned: HashSet<Hash>,
    #[serde(skip)]
    tree: Option<Arc<Tree>>,
}

// Unix socket paths are limited to 103 bytes on macOS and 107 on Linux. macOS has
// a per-user temporary directory, so use that with a digest of the canonical pool
// path. On Linux /tmp is shared with other users, so it is only the fallback for
// a pool path that is too long.
fn socket_path(home: &Path) -> Result<PathBuf> {
    let home = home.canonicalize()?;
    let private = home.join("tags.sock");
    if cfg!(target_os = "linux") && private.as_os_str().len() <= 107 {
        return Ok(private);
    }
    let id = blake3::hash(home.as_os_str().as_encoded_bytes());
    Ok(std::env::temp_dir().join(format!("kfs-{}", &id.to_hex()[..24])))
}

pub async fn request(home: &Path, op: &str, name: Option<&str>) -> Result<()> {
    let mut stream = UnixStream::connect(socket_path(home)?)
        .await
        .context("start the private pool first")?;
    stream.write_all(&serde_json::to_vec(&(op, name))?).await?;
    stream.shutdown().await?;
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await?;
    let result: Result<String, String> = serde_json::from_slice(&reply)?;
    println!("{}", result.map_err(anyhow::Error::msg)?);
    Ok(())
}

impl Core {
    pub fn checkout(&self) -> Option<Arc<Tree>> {
        self.versions.read().unwrap().tree.clone()
    }

    pub(super) async fn start_tags(self: &Arc<Self>) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let deleted = self.set.home.join("deleted.bin");
        if deleted.try_exists()? {
            let records: Vec<Deletion> = postcard::from_bytes(&std::fs::read(deleted)?)?;
            self.state.write().unwrap().deleted = records;
        }
        let path = self.set.home.join("versions.json");
        if path.try_exists()? {
            let mut versions: Versions = serde_json::from_slice(&std::fs::read(path)?)?;
            let st = self.state.read().unwrap();
            versions.local.retain(|n, h| {
                !st.deleted
                    .iter()
                    .any(|d| d.matches(n, *h, Some(&self.ep.id())))
            });
            drop(st);
            self.install(versions).await?;
        }
        let socket = socket_path(&self.set.home)?;
        if socket.try_exists()? {
            std::fs::remove_file(&socket)?;
        }
        let listener = UnixListener::bind(&socket)?;
        std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))?;
        spawn_loop(self, |core| async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut data = Vec::new();
                let result = async {
                    tokio::time::timeout(
                        Duration::from_secs(5),
                        (&mut stream).take(4096).read_to_end(&mut data),
                    )
                    .await??;
                    let (op, name): (String, Option<String>) = serde_json::from_slice(&data)?;
                    core.command(&op, name).await
                }
                .await
                .map_err(|e| format!("{e:#}"));
                let _ = stream
                    .write_all(&serde_json::to_vec(&result).unwrap())
                    .await;
            }
        });
        Ok(())
    }

    async fn command(&self, op: &str, name: Option<String>) -> Result<String> {
        let mut next = self.versions.read().unwrap().clone();
        let mut known = self.state.read().unwrap().replicas.names.clone();
        known.extend(next.local.clone());
        let mut ambiguous = HashSet::new();
        let mut providers = Vec::new();
        for (id, peer) in &self.state.read().unwrap().peers {
            for (label, hash) in &peer.tags {
                if crate::layout::validate(label).is_err() || label.eq_ignore_ascii_case("HEAD") {
                    continue;
                }
                if known
                    .insert(label.clone(), *hash)
                    .is_some_and(|h| h != *hash)
                {
                    ambiguous.insert(label.clone());
                }
                if name.as_ref() == Some(label) && peer.online() {
                    providers.push(*id);
                }
            }
        }
        let Some(name) = name else {
            ensure!(op == "tag", "missing version");
            let mut lines = vec![match &next.active {
                Some((name, hash))
                    if self
                        .state
                        .read()
                        .unwrap()
                        .deleted
                        .iter()
                        .any(|d| d.name == *name && d.hash == *hash) =>
                {
                    format!("* {name} (deleted, read-only)")
                }
                Some((name, _)) => format!("* {name}"),
                None => "* HEAD".into(),
            }];
            for key in known.keys() {
                lines.push(if ambiguous.contains(key) {
                    format!("{key} (ambiguous)")
                } else {
                    key.clone()
                });
            }
            return Ok(lines.join("\n"));
        };
        crate::layout::validate(&name)?;
        let head = name.eq_ignore_ascii_case("HEAD");
        let mut guards = Vec::new();
        let message =
            match op {
                "delete" => {
                    ensure!(!head, "HEAD cannot be deleted");
                    let hash = next
                        .local
                        .remove(&name)
                        .context("only the creator can delete an existing tag")?;
                    let mut d = Deletion {
                        owner: self.ep.id(),
                        name: name.clone(),
                        hash,
                        signature: vec![],
                    };
                    d.signature = self.key.sign(&d.message(&self.pool)).to_bytes().to_vec();
                    self.merge_deletions(&mut self.state.write().unwrap(), &[d])?;
                    format!("Deleted tag {name}")
                }
                "tag" => {
                    ensure!(next.active.is_none(), "checkout HEAD before tagging");
                    ensure!(
                        !head && !known.contains_key(&name),
                        "reserved or existing tag"
                    );
                    let root = self.set.share.clone();
                    let disk = tokio::task::spawn_blocking(move || scan(&root)).await??;
                    {
                        let st = self.state.read().unwrap();
                        ensure!(
                            disk.len() == st.own.len()
                                && st.own.iter().all(|(path, file)| disk.get(path)
                                    == Some(&(file.size, file.mtime_ns))),
                            "local changes are still being indexed, retry shortly"
                        );
                    }
                    let mut entries = self.entries();
                    entries.sort_by(|a, b| {
                        (&a.path, a.hash.as_bytes(), a.mtime).cmp(&(
                            &b.path,
                            b.hash.as_bytes(),
                            b.mtime,
                        ))
                    });
                    entries.dedup();
                    // A new incarnation must survive old deletions even when
                    // the name and every file are identical. Older readers
                    // decode the leading file vector and ignore the suffix.
                    let bytes = postcard::to_stdvec(&(&entries, rand::random::<[u8; 16]>()))?;
                    ensure!(bytes.len() as u64 <= MAX_LISTING, "snapshot too large");
                    let guard = self.store.blobs().add_bytes(bytes).temp_tag().await?;
                    next.local.insert(name.clone(), guard.hash());
                    guards.push(guard);
                    format!("Tagged {name} ({} indexed entries)", entries.len())
                }
                "checkout" if head => {
                    next.active = None;
                    "HEAD (writable)".into()
                }
                "checkout" => {
                    ensure!(
                        !ambiguous.contains(&name),
                        "multiple members published different snapshots with this name"
                    );
                    let hash = *known.get(&name).context("unknown tag")?;
                    for id in self.providers(&hash).0 {
                        if !providers.contains(&id) {
                            providers.push(id);
                        }
                    }
                    guards.push(self.store.tags().temp_tag(raw(hash)).await?);
                    self.swarm
                        .fetch_small(hash, &providers, MAX_LISTING)
                        .await?;
                    next.active = Some((name.clone(), hash));
                    format!("{name} (read-only)")
                }
                _ => anyhow::bail!("unknown operation"),
            };
        self.install(next).await?;
        Ok(message)
    }

    // Prepare all content before switching the visible tree. Named pins survive
    // restart and are independent of both the live share and cache eviction.
    async fn install(&self, mut next: Versions) -> Result<()> {
        let mut pins = HashSet::new();
        let mut guards = Vec::new();
        next.tree = None;
        let mut manifests = HashSet::new();
        for hash in next
            .local
            .values()
            .copied()
            .chain(next.active.iter().map(|a| a.1))
        {
            if !manifests.insert(hash) {
                continue;
            }
            pins.insert(hash);
            let bytes = self.store.blobs().get_bytes(hash).await?;
            ensure!(bytes.len() as u64 <= MAX_LISTING, "snapshot too large");
            let entries: Vec<FileEntry> = postcard::from_bytes(&bytes)?;
            for e in &entries {
                ensure!(
                    crate::index::path_ok(&e.path) && e.size <= MAX_FILE,
                    "invalid snapshot entry"
                );
                if pins.insert(e.hash) {
                    guards.push(self.store.tags().temp_tag(raw(e.hash)).await?);
                    if !self.store.blobs().has(e.hash).await? {
                        self.swarm
                            .fetch_all(e.hash, e.size)
                            .await
                            .with_context(|| format!("could not pin {}", e.path))?;
                    }
                }
            }
            if next.active.as_ref().is_some_and(|a| a.1 == hash) {
                next.tree = Some(Arc::new(Tree::build(&entries, &Tree::empty(), now_ms())));
            }
        }
        let old = self.versions.read().unwrap().pinned.clone();
        for h in pins.difference(&old) {
            self.store
                .tags()
                .set(format!("snapshot/{}", h.to_hex()), raw(*h))
                .await?;
        }
        let gate = self.mount_gate.write().await;
        write_private(
            &self.set.home.join("versions.json"),
            &serde_json::to_vec(&next)?,
        )?;
        next.pinned = pins.clone();
        *self.versions.write().unwrap() = next;
        drop(gate);
        self.publish.notify_one();
        for h in old.difference(&pins) {
            if let Err(e) = self
                .store
                .tags()
                .delete(format!("snapshot/{}", h.to_hex()))
                .await
            {
                tracing::warn!("removing snapshot pin: {e}");
            }
        }
        Ok(())
    }
}

// Automatic copies use the ordinary cache tags and budget. Only publish a
// name once every blob is complete, and keep it out of live-file eviction.
#[derive(Default)]
pub(super) struct Replicas {
    pub names: BTreeMap<String, Hash>,
    pub pins: HashSet<Hash>,
    pub owners: BTreeMap<String, EndpointId>,
    members: BTreeMap<String, Vec<Hash>>,
}

fn contents(bytes: &[u8], manifest: Hash) -> Result<HashMap<Hash, u64>> {
    ensure!(bytes.len() as u64 <= MAX_LISTING, "snapshot too large");
    let entries: Vec<FileEntry> = postcard::from_bytes(bytes)?;
    let mut blobs = HashMap::from([(manifest, bytes.len() as u64)]);
    for e in entries {
        ensure!(
            crate::index::path_ok(&e.path) && e.size <= MAX_FILE,
            "invalid tag entry"
        );
        ensure!(
            blobs
                .insert(e.hash, e.size)
                .is_none_or(|size| size == e.size),
            "inconsistent sizes"
        );
    }
    Ok(blobs)
}

impl Core {
    pub(super) async fn restore_replicas(&self) -> Result<()> {
        let path = self.set.home.join("replicas.json");
        if !path.try_exists()? {
            return Ok(());
        }
        let bytes = std::fs::read(path)?;
        let (mut names, owners): (BTreeMap<String, Hash>, BTreeMap<String, EndpointId>) =
            match serde_json::from_slice(&bytes) {
                Ok(pair) => pair,
                Err(_) => (serde_json::from_slice(&bytes)?, BTreeMap::new()),
            };
        filter(&mut names, &owners, &self.state.read().unwrap().deleted);
        let mut remaining = self.set.cache;
        for (name, hash) in names {
            if !self.store.blobs().has(hash).await? {
                continue;
            }
            let bytes = self.store.blobs().get_bytes(hash).await?;
            let blobs = contents(&bytes, hash)?;
            let mut st = self.state.write().unwrap();
            if blobs
                .keys()
                .all(|h| st.cache.get(h).is_some_and(|c| c.complete))
            {
                let needed: u64 = blobs
                    .iter()
                    .filter(|(h, _)| !st.replicas.pins.contains(*h))
                    .map(|(_, size)| *size)
                    .sum();
                if needed > remaining {
                    continue;
                }
                remaining -= needed;
                if let Some(owner) = owners.get(&name) {
                    st.replicas.owners.insert(name.clone(), *owner);
                }
                st.replicas
                    .members
                    .insert(name.clone(), blobs.keys().copied().collect());
                st.replicas.names.insert(name, hash);
                st.replicas.pins.extend(blobs.into_keys());
            }
        }
        Ok(())
    }

    pub(super) async fn replicate_tags(&self) {
        let mut retry = HashMap::new();
        tokio::time::sleep(Duration::from_secs(12)).await;
        loop {
            retry.retain(|_, until| *until > Instant::now());
            let candidates = {
                let st = self.state.read().unwrap();
                let versions = self.versions.read().unwrap();
                let mut names = BTreeMap::new();
                for peer in st.peers.values().filter(|p| p.online()) {
                    for (name, hash) in &peer.tags {
                        if st.replicas.names.contains_key(name)
                            || versions.local.contains_key(name)
                            || crate::layout::validate(name).is_err()
                            || name.eq_ignore_ascii_case("HEAD")
                        {
                            continue;
                        }
                        let entry = names.entry(name.clone()).or_insert(Some(*hash));
                        if *entry != Some(*hash) {
                            *entry = None;
                        }
                    }
                }
                names
            };
            for (name, hash) in candidates {
                let Some(hash) = hash else { continue };
                if retry.contains_key(&hash) {
                    continue;
                }
                if let Err(e) = self.replicate_tag(&name, hash).await {
                    tracing::debug!(name, "tag replication: {e:#}");
                    retry.insert(hash, Instant::now() + Duration::from_secs(60));
                }
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    }

    async fn replicate_tag(&self, name: &str, hash: Hash) -> Result<()> {
        let sources: Vec<_> = self
            .state
            .read()
            .unwrap()
            .peers
            .iter()
            .filter(|(_, p)| p.online() && p.tags.get(name) == Some(&hash))
            .map(|(id, _)| *id)
            .collect();
        if sources.is_empty() || sources.len() >= self.set.replicas {
            return Ok(());
        }
        let owner = self
            .state
            .read()
            .unwrap()
            .peers
            .get(&sources[0])
            .and_then(|p| p.owners.get(name))
            .copied();
        let mut guards = vec![self.store.tags().temp_tag(raw(hash)).await?];
        let bytes = self
            .swarm
            .fetch_small(hash, &sources, MAX_LISTING.min(self.set.cache))
            .await?;
        let blobs = contents(&bytes, hash)?;
        {
            let st = self.state.read().unwrap();
            let needed = blobs
                .iter()
                .try_fold(0u64, |sum, (h, size)| {
                    sum.checked_add(size.saturating_sub(st.cache.get(h).map_or(0, |c| c.bytes)))
                })
                .context("snapshot size overflow")?;
            let used: u64 = st.cache.values().map(|c| c.bytes).sum();
            ensure!(
                needed <= self.set.cache.saturating_sub(used),
                "not enough cache for tag"
            );
            // Prefer the same candidates on all peers, as with live files.
            let score = |id: &EndpointId| {
                *blake3::hash(&[hash.as_bytes().as_slice(), id.as_bytes()].concat()).as_bytes()
            };
            let mine = score(&self.ep.id());
            let ahead = st
                .peers
                .iter()
                .filter(|(id, p)| {
                    p.online()
                        && !p.tags.contains_key(name)
                        && p.ann.free > 0
                        && p.ann.free >= needed
                        && score(id) > mine
                })
                .count();
            if ahead >= self.set.replicas - sources.len() {
                return Ok(());
            }
        }
        for (&h, &size) in &blobs {
            guards.push(self.store.tags().temp_tag(raw(h)).await?);
            if !self.store.blobs().has(h).await? {
                self.swarm.fetch_all(h, size).await?;
            }
            ensure!(
                self.store.blobs().observe(h).await?.size() == size,
                "wrong tagged file size"
            );
        }
        // Eviction must not remove a cache tag between writing it and
        // recording the complete replica. Downloads never hold this lock.
        let _gate = self.cache_gate.lock().await;
        {
            let st = self.state.read().unwrap();
            let other: u64 = st
                .cache
                .iter()
                .filter(|(h, _)| !blobs.contains_key(*h))
                .map(|(_, c)| c.bytes)
                .sum();
            ensure!(
                blobs.values().sum::<u64>() <= self.set.cache.saturating_sub(other),
                "cache filled during replication"
            );
        }
        for h in blobs.keys() {
            self.store.tags().set(cache_tag(h), raw(*h)).await?;
        }
        {
            let mut st = self.state.write().unwrap();
            ensure!(
                !st.deleted
                    .iter()
                    .any(|d| d.matches(name, hash, owner.as_ref())),
                "tag deleted during replication"
            );
            let mut owners = st.replicas.owners.clone();
            if let Some(id) = owner {
                owners.insert(name.to_owned(), id);
            }
            let mut names = st.replicas.names.clone();
            names.insert(name.to_owned(), hash);
            write_private(
                &self.set.home.join("replicas.json"),
                &serde_json::to_vec(&(&names, &owners))?,
            )?;
            st.replicas.owners = owners;
            st.replicas
                .members
                .insert(name.to_owned(), blobs.keys().copied().collect());
            st.replicas.names = names;
            for (h, size) in blobs {
                st.replicas.pins.insert(h);
                st.cache.insert(
                    h,
                    CacheItem {
                        bytes: size,
                        complete: true,
                        used: Instant::now(),
                    },
                );
            }
        }
        self.publish.notify_one();
        self.dirty.notify_one();
        tracing::info!(name, "replicated tag");
        Ok(())
    }
}

// Keep the creator's signed deletion even after all snapshot bytes are gone.
// Replicas relay it verbatim, including to members that missed the original.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deletion {
    owner: EndpointId,
    name: String,
    hash: Hash,
    signature: Vec<u8>,
}

impl Deletion {
    fn message(&self, pool: &[u8; 32]) -> Vec<u8> {
        postcard::to_stdvec(&("kfs-delete-tag-v1", pool, self.owner, &self.name, self.hash))
            .unwrap()
    }
    fn valid(&self, pool: &[u8; 32]) -> bool {
        let Ok(bytes) = self.signature.as_slice().try_into() else {
            return false;
        };
        crate::layout::validate(&self.name).is_ok()
            && self
                .owner
                .verify(&self.message(pool), &iroh::Signature::from_bytes(&bytes))
                .is_ok()
    }
    fn matches(&self, name: &str, hash: Hash, owner: Option<&EndpointId>) -> bool {
        self.name == name && self.hash == hash && owner.is_none_or(|id| *id == self.owner)
    }
}

pub(super) fn filter(
    names: &mut BTreeMap<String, Hash>,
    owners: &BTreeMap<String, EndpointId>,
    deleted: &[Deletion],
) {
    names.retain(|name, hash| {
        !deleted
            .iter()
            .any(|d| d.matches(name, *hash, owners.get(name)))
    });
}

impl Core {
    pub(super) fn merge_deletions(&self, st: &mut State, incoming: &[Deletion]) -> Result<()> {
        if incoming.is_empty() || incoming == st.deleted {
            return Ok(());
        }
        let mut deleted = st.deleted.clone();
        for d in incoming {
            if !deleted.contains(d) && d.valid(&self.pool) {
                deleted.push(d.clone());
            }
        }
        if deleted.len() == st.deleted.len() {
            return Ok(());
        }
        write_private(
            &self.set.home.join("deleted.bin"),
            &postcard::to_stdvec(&deleted)?,
        )?;
        for peer in st.peers.values_mut() {
            filter(&mut peer.tags, &peer.owners, &deleted);
        }
        let r = &mut st.replicas;
        filter(&mut r.names, &r.owners, &deleted);
        r.owners.retain(|n, _| r.names.contains_key(n));
        r.members.retain(|n, _| r.names.contains_key(n));
        r.pins = r.members.values().flatten().copied().collect();
        st.deleted = deleted;
        self.publish.notify_one();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deletion_is_bound_to_creator_pool_name_and_manifest() {
        let key = SecretKey::generate();
        let pool = [1; 32];
        let hash = Hash::new(b"original");
        let mut d = Deletion {
            owner: key.public(),
            name: "v1".into(),
            hash,
            signature: vec![],
        };
        d.signature = key.sign(&d.message(&pool)).to_bytes().to_vec();
        assert!(d.valid(&pool));
        assert!(!d.valid(&[2; 32]));
        let other = SecretKey::generate();
        assert!(!d.matches("v1", hash, Some(&other.public())));
        assert!(!d.matches("v1", Hash::new(b"replacement"), Some(&key.public())));
        let mut forged = d.clone();
        forged.signature = other.sign(&d.message(&pool)).to_bytes().to_vec();
        assert!(!forged.valid(&pool));
        forged = d.clone();
        forged.name = "v2".into();
        assert!(!forged.valid(&pool));
        d.hash = Hash::new(b"replacement");
        assert!(!d.valid(&pool));
    }
}
