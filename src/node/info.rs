// SPDX-License-Identifier: MPL-2.0
//! What is known about one file or folder: whether a storage device has it, who else
//! does, and its versions. All of it comes from what members announce about themselves.
use serde_json::{Value, json};

use super::*;
use crate::{
    report::ago,
    index::{FileBody, Kind},
    layout::nfc,
};

/// Paths listed for a folder.
const MAX_PENDING: usize = 1000;

/// How far one version of a file has got.
#[derive(Debug, PartialEq, Eq)]
enum Safety {
    Stored,
    Short,
    Copying,
    Saving,
    Missing,
}

impl Safety {
    fn name(&self) -> &'static str {
        match self {
            Self::Stored => "stored",
            Self::Short => "short",
            Self::Copying => "copying",
            Self::Saving => "saving",
            Self::Missing => "missing",
        }
    }

    fn summary(&self, keeper: &str) -> String {
        match self {
            Self::Stored => format!("On a {keeper}"),
            Self::Short => "Below the copy target".into(),
            Self::Copying => format!("Copying to a {keeper}"),
            Self::Saving => "Saving your changes".into(),
            Self::Missing => format!("Not on a {keeper}"),
        }
    }
}

/// A storage member, as far as one blob is concerned.
struct StorageBox<'a> {
    name: &'a str,
    /// None if it was never heard from.
    peer: Option<&'a Peer>,
}

fn list(names: &[&str]) -> String {
    names.join(", ")
}

/// When a member was last heard from. Its own clock is used for what was read from disk.
fn heard(p: &Peer, now: u64) -> u64 {
    p.last_seen.map_or(p.ann.seq, |t| now.saturating_sub(t.elapsed().as_millis() as u64)).min(now)
}

/// All `(hash, sealed_size)` blobs of `f`: its single blob, or its chunk list plus unique chunks.
/// Returns `None` if `f` is chunked and its chunk list has not been read on this device yet.
fn file_blobs(st: &State, f: &FileBody) -> Option<Vec<(Hash, u64)>> {
    if !f.is_chunked() {
        return Some(vec![(f.hash, f.sealed())]);
    }
    let chunks = st.chunks.get(&f.hash)?;
    let mut out = Vec::with_capacity(1 + chunks.len());
    out.push((f.hash, f.sealed()));
    out.extend_from_slice(chunks);
    Some(out)
}

/// Whether a storage device has every blob of a file, and if not, why. `here` says whether
/// every blob has a full copy on some online device (or this device) to pass on. `keeper` is what
/// the pool calls a storage device.
fn judge_blobs(st: &State, blobs: &[(Hash, u64)], boxes: &[StorageBox], here: bool, keeper: &str, now: u64) -> (Safety, String) {
    let known = || boxes.iter().filter_map(|b| Some((b.name, b.peer?)));
    // The most recent report counts. One from long ago says little.
    let holder = known()
        .filter(|(_, p)| p.remembered(now) && blobs.iter().all(|(h, _)| st.copies([*p], h).next().is_some()))
        .max_by_key(|(_, p)| (p.online(), heard(p, now)));
    if let Some((name, p)) = holder {
        let detail = if p.online() {
            format!("{name} has this exact version and is online.")
        } else {
            format!("{name} has this exact version. It is offline, last heard from {}.", ago(heard(p, now)))
        };
        return (Safety::Stored, detail);
    }
    let missing_for = |p: &Peer| -> u64 {
        blobs
            .iter()
            .filter(|(h, _)| !p.complete.contains(h) && !p.partial.contains(h))
            .map(|(_, s)| *s)
            .fold(0u64, u64::saturating_add)
    };
    let online: Vec<(&str, &Peer)> = known().filter(|(_, p)| p.online()).collect();
    let copying = online.iter().find(|(_, p)| {
        p.ann.stable && !p.ann.transient
            && !st.unconfirmed.contains_key(&p.ann.addr.id)
            && blobs.iter().any(|(h, _)| p.complete.contains(h) || p.partial.contains(h))
    });
    if let Some((name, _)) = copying
        && here
        && online.iter().any(|(_, p)| p.ann.free >= missing_for(p))
    {
        return (Safety::Copying, format!("{name} has part of it so far."));
    }
    let names: Vec<&str> = boxes.iter().map(|b| b.name).collect();
    let detail = if boxes.is_empty() {
        format!("This pool has no {keeper}.")
    } else if online.is_empty() {
        format!("Offline: {}. It will copy the file when it is back.", list(&names))
    } else if !here {
        "No device that is online has a full copy to pass on.".into()
    } else if online.iter().all(|(_, p)| p.ann.free < missing_for(p)) {
        let names: Vec<&str> = online.iter().map(|(n, _)| *n).collect();
        format!("No room for it on: {}.", list(&names))
    } else {
        format!("Waiting for a {keeper} to copy it.")
    };
    (Safety::Missing, detail)
}

/// The first of `known` that is `path`, or lies below it, in another spelling. Returns
/// the part that stands for `path`.
fn respell<'a>(path: &str, known: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    let wanted = nfc(path);
    let depth = path.split('/').count();
    known.into_iter().find_map(|k| {
        let end = k.match_indices('/').nth(depth - 1).map_or(k.len(), |(i, _)| i);
        (nfc(&k[..end]) == wanted).then(|| &k[..end])
    })
}

impl Core {
    /// The path as the pool spells it. Programs on macOS may write an accented letter in
    /// another way than the pool does, and it would not be found.
    pub(crate) fn spelled(&self, path: &str) -> String {
        if path.is_ascii() {
            return path.to_string();
        }
        let shown = self.checkout();
        let tree = self.tree.read().unwrap();
        let tree = shown.as_deref().unwrap_or(&tree);
        let st = self.state.read().unwrap();
        if tree.find(path).is_some() || st.index.records.contains_key(path) {
            return path.to_string();
        }
        let shown = tree.nodes.values().map(|n| n.path.as_str());
        let known = shown.chain(st.index.records.keys().map(String::as_str)).chain(st.staged.keys().map(String::as_str));
        respell(path, known).unwrap_or(path).to_string()
    }

    pub(crate) async fn backup(&self, path: &str) -> Result<Option<crate::files::Backup>> {
        let snapshot = self.checkout();
        let mut pending = if snapshot.is_some() { HashMap::new() } else { self.unsaved().await? };
        let live = self.tree.read().unwrap();
        let tree = snapshot.as_deref().unwrap_or(&live);
        let st = self.state.read().unwrap();
        let prefix = if path.is_empty() { String::new() } else { format!("{path}/") };
        pending.retain(|p, _| p == path || p.starts_with(&prefix));
        if pending.is_empty() && tree.find(path).is_none() { return Ok(None) }
        let mut result = crate::files::Backup::default();
        for (name, file, _) in tree.files_under(path) {
            result.files += 1;
            if pending.remove(&name).is_none() && st.file_backed_up(file) {
                result.backed_up += 1;
            }
        }
        result.files += pending.len();
        Ok(Some(result))
    }

    pub(super) async fn info(&self, path: &str) -> Result<Value> {
        ensure!(!storage::hidden(path), "this is a system file, which stays on this device and is not shared");
        // A snapshot hides files being edited.
        let snapshot = self.checkout();
        let unsaved = if snapshot.is_some() || !self.edits() { HashMap::new() } else { self.unsaved().await? };
        let path = &self.spelled(path);
        let path = &match respell(path, unsaved.keys().map(String::as_str)) {
            Some(p) if self.with_tree(|t| t.find(path).is_none()) => p.to_string(),
            _ => path.clone(),
        };

        // A conflict copy has no record of its own.
        let record = |tree: &Tree| tree.conflicts.get(path).map_or(path.as_str(), |(record, _)| record).to_string();
        let useless = self.useless(&snapshot.as_deref().map_or_else(|| self.with_tree(record), record)).await;
        let (now, history) = (now_ms(), self.history_time());
        let m = self.members.read().unwrap();
        let live = self.tree.read().unwrap();
        let tree = snapshot.as_deref().unwrap_or(&live);
        let st = self.state.read().unwrap();
        let others = || m.view.members.iter().filter(|(id, _)| **id != self.ep.id() && **id != self.pool);
        let boxes: Vec<StorageBox> = others()
            .filter(|(id, _)| m.view.keeps_copies(id) || !m.view.is_governed()
                && st.peers.get(*id).is_some_and(|p| p.ann.stable && !p.ann.transient))
            .map(|(id, d)| StorageBox { name: &d.device.name, peer: st.peers.get(id) })
            .collect();
        // In a pool made in the console any device can be set to keep everything, also this one.
        let keeper = if m.view.is_governed() { "device that keeps everything" } else { "stable device" };
        let keeps = m.view.keeps_copies(&self.ep.id());
        let target = m.view.replicas() as usize;
        let stable = !self.set.uncounted() && (keeps || !m.view.is_governed()) && m.role.is_some();
        let mine = |h: &Hash| st.blobs.get(h).is_some_and(|b| b.complete) && !st.damaged.contains(h);
        let check = |f: &FileBody| match file_blobs(&st, f) {
            None if keeps => (Safety::Missing, "This device keeps every file, and is still getting this one.".into()),
            Some(blobs) => {
                let here = blobs.iter().all(|(h, _)| {
                    mine(h) || st.peers.values().any(|p| p.online() && p.complete.contains(h))
                });
                let peers = boxes.iter().filter_map(|b| b.peer)
                    .filter(|p| p.remembered(now) && !st.pending.contains_key(&p.ann.addr.id));
                let least = blobs.iter().map(|(h, _)| {
                    usize::from(stable && mine(h) && !st.withdrawn.contains_key(h)) + st.copies(peers.clone(), h).count()
                }).min().unwrap_or(0);
                let (state, detail) = if stable && blobs.iter().all(|(h, _)| mine(h)) {
                    (Safety::Stored, "This device has this exact version.".into())
                } else {
                    judge_blobs(&st, &blobs, &boxes, here, keeper, now)
                };
                if least >= target {
                    if state == Safety::Stored { (state, detail) }
                    else { (Safety::Stored, format!("Every part has at least {target} stable copies.")) }
                } else if state == Safety::Stored {
                    (Safety::Short, format!("{detail} Only {least} of {target} required stable copies confirmed for every part."))
                } else { (state, detail) }
            }
            None if boxes.is_empty() => (Safety::Missing, format!("This pool has no {keeper}.")),
            None => (
                Safety::Missing,
                format!("Its chunk list has not been read here yet, so it is not known whether a {keeper} has all of it."),
            ),
        };
        let saving = || (Safety::Saving, "The latest version has not left this device yet.".to_string());

        let node = tree.find(path);
        let folder = path.is_empty() || matches!(node.map(|n| &n.kind), Some(Kind::Dir(_)));
        let prefix = if path.is_empty() { String::new() } else { format!("{path}/") };
        if folder || (node.is_none() && unsaved.keys().any(|p| p.starts_with(&prefix))) {
            let files = tree.files_under(path);
            let mut pending: BTreeSet<&str> = unsaved.keys().filter(|p| p.starts_with(&prefix)).map(String::as_str).collect();
            let total = files.len() + pending.iter().filter(|p| tree.find(p).is_none()).count();
            pending.extend(files.iter().filter(|(_, f, _)| check(f).0 != Safety::Stored).map(|(p, ..)| p.as_str()));
            let stored = total - pending.len();
            let summary = match total {
                0 => "No files in this folder".to_string(),
                1 if stored == 1 => "The file meets the copy target".into(),
                1 => "The file is below the copy target".into(),
                _ => format!("{stored} of {total} files meet the copy target"),
            };
            let detail = match (boxes.is_empty() && !stable, stored == total) {
                (true, _) => format!("This pool has no {keeper}."),
                (_, true) => String::new(),
                _ => "Not there yet:".into(),
            };
            return Ok(json!({
                "path": path, "folder": true, "files": total, "stored": stored, "summary": summary, "detail": detail,
                "state": if stored == total { "stored" } else { "missing" },
                "pending": pending.into_iter().take(MAX_PENDING).collect::<Vec<_>>(),
            }));
        }

        let local = unsaved.get(path);
        let shown = match node.map(|n| (&n.kind, n.mtime)) {
            Some((Kind::File(f), mtime)) => Some((f, mtime)),
            _ => None,
        };
        ensure!(shown.is_some() || local.is_some(), "there is no file at {path:?}");
        let (safety, detail) = match shown {
            Some((f, _)) if local.is_none() => check(f),
            _ => saving(),
        };
        let holds = |full: bool, part: bool| if full { "full" } else if part { "part" } else { "none" };
        let mut devices = Vec::new();
        // While an edit is being saved nobody else can have it, so there is nothing to list.
        if let (Some((f, _)), None) = (shown, local) {
            let blobs = file_blobs(&st, f);
            let role = m.role.map(|r| r.to_string());
            let (my_full, my_part) = match &blobs {
                Some(blobs) => (
                    blobs.iter().all(|(h, _)| mine(h)),
                    blobs.iter().any(|(h, _)| st.blobs.contains_key(h)),
                ),
                // Without the chunk list, this device cannot know it holds all of the file.
                None => (false, st.blobs.contains_key(&f.hash)),
            };
            devices.push(json!({ "name": self.device, "role": role, "this": true, "online": true,
                                 "holds": holds(my_full, my_part) }));
            let mut rest: Vec<_> = others().map(|(id, d)| (d, st.peers.get(id))).collect();
            rest.sort_by_key(|(d, _)| (!m.view.keeps_copies(&d.device.id), d.device.name.clone()));
            devices.extend(rest.into_iter().map(|(d, p)| {
                let (full, part) = match &blobs {
                    Some(blobs) => (
                        p.is_some_and(|p| blobs.iter().all(|(h, _)| p.complete.contains(h))),
                        p.is_some_and(|p| blobs.iter().any(|(h, _)| p.complete.contains(h) || p.partial.contains(h))),
                    ),
                    None => (
                        false,
                        p.is_some_and(|p| p.complete.contains(&f.hash) || p.partial.contains(&f.hash)),
                    ),
                };
                json!({ "name": d.device.name, "role": d.role.to_string(), "this": false, "holds": holds(full, part),
                        "online": p.is_some_and(Peer::online), "heard": p.map(|p| heard(p, now)) })
            }));
        }
        let record = record(tree);
        let versions = control::versions(&st, &record, &m.view, history, &useless);
        let size = local.copied().or(shown.map(|(f, _)| f.len()));
        Ok(json!({
            "path": path, "folder": false, "size": size, "modified": shown.map(|(_, t)| t),
            "state": safety.name(), "summary": safety.summary(keeper), "detail": detail,
            "record": record, "devices": devices, "versions": versions,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 24 * 3600 * 1000;

    fn peer(seq: u64, online: bool, free: u64, complete: &[Hash], partial: &[Hash]) -> Peer {
        let key = SecretKey::generate();
        let mut ann = Announcement::new(EndpointAddr::new(key.public()), seq, Hash::new("l"), Hash::new("h"));
        ann.stable = true;
        ann.free = free;
        Peer {
            signed: Signed::new(&ann, &key, &key.public()),
            ann,
            complete: complete.iter().copied().collect(),
            partial: partial.iter().copied().collect(),
            wanted: HashMap::new(),
            past: None,
            last_seen: online.then(Instant::now),
        }
    }

    #[test]
    fn says_whether_a_storage_device_has_it() {
        let (h, old, now) = (Hash::new("new"), Hash::new("old"), 100 * DAY);
        let ask = |p: Option<&Peer>, here| {
            let (safety, detail) = judge_blobs(&State::default(), &[(h, 50)], &[StorageBox { name: "box", peer: p }], here, "storage device", now);
            (safety, detail)
        };
        assert_eq!(ask(Some(&peer(now, true, 0, &[h], &[])), true).0, Safety::Stored);
        let mut transient = peer(now, true, 0, &[h], &[]);
        transient.ann.transient = true;
        assert_eq!(ask(Some(&transient), true).0, Safety::Missing);
        let (safety, detail) = ask(Some(&peer(now - 2 * 3_600_000, false, 0, &[h], &[])), true);
        assert_eq!(safety, Safety::Stored, "an offline holder counts");
        assert!(detail.contains("offline"), "{detail}");
        assert_eq!(ask(Some(&peer(now - 31 * DAY, false, 0, &[h], &[])), true).0, Safety::Missing, "but not for ever");
        assert_eq!(ask(Some(&peer(now, true, 100, &[old], &[])), true).0, Safety::Missing, "an older version does not count");
        assert_eq!(ask(Some(&peer(now, true, 100, &[], &[h])), true).0, Safety::Copying);
        assert!(ask(Some(&peer(now, true, 49, &[], &[])), true).1.starts_with("No room"));
        assert!(ask(Some(&peer(now, true, 50, &[], &[])), true).1.starts_with("Waiting"));
        assert!(ask(Some(&peer(now, true, 50, &[], &[])), false).1.starts_with("No device"));
        assert!(ask(None, true).1.starts_with("Offline"));
        assert!(judge_blobs(&State::default(), &[(h, 50)], &[], true, "storage device", now).1.contains("no storage device"));
    }

    #[test]
    fn judge_chunked_requires_list_and_every_chunk() {
        let (list_h, c1, c2, now) = (Hash::new("list"), Hash::new("c1"), Hash::new("c2"), 100 * DAY);
        let blobs = [(list_h, 200), (c1, 1000), (c2, 1000)];
        let ask = |p: Option<&Peer>, here| {
            judge_blobs(&State::default(), &blobs, &[StorageBox { name: "box", peer: p }], here, "storage device", now)
        };
        // All three blobs complete -> Stored (online and remembered offline).
        assert_eq!(ask(Some(&peer(now, true, 0, &[list_h, c1, c2], &[])), true).0, Safety::Stored);
        assert_eq!(ask(Some(&peer(now - DAY, false, 0, &[list_h, c1, c2], &[])), true).0, Safety::Stored);
        // Missing one chunk -> Copying when online with room for the missing chunk.
        assert_eq!(ask(Some(&peer(now, true, 1000, &[list_h, c1], &[])), true).0, Safety::Copying);
        // Missing list only -> Copying.
        assert_eq!(ask(Some(&peer(now, true, 200, &[c1, c2], &[])), true).0, Safety::Copying);
        // Has c1, not enough room for list + c2 (1200 bytes) -> No room (Missing).
        let (s, d) = ask(Some(&peer(now, true, 1199, &[c1], &[])), true);
        assert_eq!(s, Safety::Missing);
        assert!(d.starts_with("No room"), "{d}");
        // Has c1, but nobody online has the rest -> No device (Missing).
        let (s, d) = ask(Some(&peer(now, true, 5000, &[c1], &[])), false);
        assert_eq!(s, Safety::Missing);
        assert!(d.starts_with("No device"), "{d}");
        // Offline box missing one chunk -> Missing (Offline).
        assert_eq!(ask(Some(&peer(now - DAY, false, 5000, &[list_h, c1], &[])), true).0, Safety::Missing);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn chunked_file_and_folder_info_handles_unknown_partial_and_full_copies() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("puddle-info-chunked-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir)?;
        let root = SecretKey::generate();
        let alice_cfg = Config::new(root.public(), "test".into(), "alice".into());
        let box_cfg = Config::new(root.public(), "test".into(), "box".into());
        let now = now_ms();
        let (mut log, _) = Log::create(&root, alice_cfg.as_device(), now)?;
        log.add(&root, box_cfg.as_device(), Role::Storage, now + 1)?;
        alice_cfg.init(&dir, &log)?;

        let work = crate::layout::work(&dir)?;
        let set = Settings::new(dir.clone(), work, RelayMode::Disabled, Discovery::default(), Default::default());
        let (_tx, mut stop) = watch::channel(false);
        let core = start(Config::load_with(&dir, None)?, set, &mut stop).await?.context("stopped")?;

        let secret = [4; 32];
        let plain = [7; 32];
        let list_plain = [8; 32];
        let file_size = 12 << 20;
        let list_size = 256;
        let key = crypto::chunk_list_key(&secret, &list_plain, list_size, &plain, file_size);
        let list_h = Hash::new("list-blob");
        let (c1, c2) = (Hash::new("chunk-1"), Hash::new("chunk-2"));
        let body = FileBody::new(list_h, list_size, key, plain, false);
        assert!(body.is_chunked());
        assert_eq!(body.len(), file_size);

        // A complete chunk list must be on disk: the background passes read it, and a read that
        // fails marks it damaged. So only part of the list is here until the test gives it its
        // chunks, and box is offline meanwhile, so no pass fetches the rest.
        {
            let mut st = core.state.write().unwrap();
            st.index.write("docs/movie.bin", core.ep.id(), Body::File(body.clone()), now, now);
            st.blobs.insert(list_h, storage::Item { bytes: list_size / 2, complete: false, used: Instant::now() });
            // Box claims to have list_h + c1 + c2, but alice has NOT read the chunk list yet!
            let box_key = box_cfg.key();
            let mut ann = Announcement::new(EndpointAddr::new(box_key.public()), now_ms(), Hash::new("l"), Hash::new("h"));
            ann.stable = true;
            ann.free = 100 << 20;
            st.peers.insert(
                box_key.public(),
                Peer {
                    signed: Signed::new(&ann, &box_key, &root.public()),
                    ann,
                    complete: HashSet::from([list_h, c1, c2]),
                    partial: HashSet::new(),
                    wanted: HashMap::new(),
                    past: None,
                    last_seen: None,
                },
            );
        }
        core.rebuild();

        // 1. Chunk list not read here yet: MUST NOT say "stored" or "full"!
        let reply = core.info("docs/movie.bin").await?;
        assert_eq!(reply["state"], "missing", "{reply}");
        assert_eq!(reply["size"], file_size);
        assert!(reply["detail"].as_str().unwrap().contains("chunk list"), "{reply}");
        let holds = |r: &Value, name: &str| {
            r["devices"].as_array().unwrap().iter().find(|d| d["name"] == name).unwrap()["holds"].as_str().unwrap().to_string()
        };
        assert_eq!(holds(&reply, "alice"), "part");
        assert_eq!(holds(&reply, "box"), "part");
        let folder = core.info("docs").await?;
        assert_eq!((folder["state"].as_str(), folder["stored"].as_u64(), folder["files"].as_u64()), (Some("missing"), Some(0), Some(1)));
        assert_eq!(folder["pending"], json!(["docs/movie.bin"]));

        // 2. Now the chunk list is read, and box only has list + c1 (missing c2), while alice has list + c1 + c2.
        // All of it changes under one lock, so a background pass sees the list either whole or not at all.
        {
            let mut st = core.state.write().unwrap();
            st.blobs.insert(list_h, storage::Item { bytes: body.sealed(), complete: true, used: Instant::now() });
            st.chunks.insert(list_h, vec![(c1, 6 << 20), (c2, 6 << 20)]);
            st.blobs.insert(c1, storage::Item { bytes: 6 << 20, complete: true, used: Instant::now() });
            st.blobs.insert(c2, storage::Item { bytes: 6 << 20, complete: true, used: Instant::now() });
            let box_peer = st.peers.get_mut(&box_cfg.key().public()).unwrap();
            box_peer.complete.remove(&c2);
            box_peer.last_seen = Some(Instant::now());
        }
        let reply = core.info("docs/movie.bin").await?;
        assert_eq!(reply["state"], "short", "{reply}");
        assert_eq!(holds(&reply, "alice"), "full");
        assert_eq!(holds(&reply, "box"), "part");
        let folder = core.info("docs").await?;
        assert_eq!((folder["state"].as_str(), folder["stored"].as_u64()), (Some("missing"), Some(0)));

        // One complete holder is still short when a chunk has no second copy.
        {
            let mut st = core.state.write().unwrap();
            st.blobs.remove(&c2);
            st.peers.get_mut(&box_cfg.key().public()).unwrap().complete.insert(c2);
        }
        let reply = core.info("docs/movie.bin").await?;
        assert_eq!(reply["state"], "short", "{reply}");
        assert_eq!(core.info("docs").await?["stored"], 0);
        assert_eq!(holds(&reply, "alice"), "part");
        assert_eq!(holds(&reply, "box"), "full");
        core.state.write().unwrap().blobs.insert(c2, storage::Item { bytes: 6 << 20, complete: true, used: Instant::now() });
        assert_eq!(core.info("docs/movie.bin").await?["state"], "stored");
        let folder = core.info("docs").await?;
        assert_eq!((folder["state"].as_str(), folder["stored"].as_u64(), folder["files"].as_u64()), (Some("stored"), Some(1), Some(1)));
        assert_eq!(folder["pending"], json!([]));

        core.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(&dir).ok();
        Ok(())
    }

    #[test]
    fn finds_names_in_another_spelling() {
        let known = ["a.txt", "caf\u{e9}/sub/x.txt", "u\u{308}ber.txt"];
        assert_eq!(respell("cafe\u{301}", known), Some("caf\u{e9}"));
        assert_eq!(respell("cafe\u{301}/sub/x.txt", known), Some("caf\u{e9}/sub/x.txt"));
        assert_eq!(respell("\u{fc}ber.txt", known), Some("u\u{308}ber.txt"));
        assert_eq!(respell("cafe\u{301}/sub/x.txt/y", known), None);
        assert_eq!(respell("cafe", known), None);
    }
}
