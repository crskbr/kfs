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
    Copying,
    Saving,
    Missing,
}

impl Safety {
    fn name(&self) -> &'static str {
        match self {
            Self::Stored => "stored",
            Self::Copying => "copying",
            Self::Saving => "saving",
            Self::Missing => "missing",
        }
    }

    fn summary(&self) -> &'static str {
        match self {
            Self::Stored => "On a storage device",
            Self::Copying => "Copying to a storage device",
            Self::Saving => "Saving your changes",
            Self::Missing => "Not on a storage device",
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

/// Whether a storage device has this blob, and if not, why. `here` says whether anyone
/// who is online could hand it over.
fn judge(st: &State, hash: &Hash, size: u64, boxes: &[StorageBox], here: bool, now: u64) -> (Safety, String) {
    let known = || boxes.iter().filter_map(|b| Some((b.name, b.peer?)));
    // The most recent report counts. One from long ago says little.
    let holder = known()
        .filter(|(_, p)| p.remembered(now) && st.copies([*p], hash).next().is_some())
        .max_by_key(|(_, p)| (p.online(), heard(p, now)));
    if let Some((name, p)) = holder {
        let detail = if p.online() {
            format!("{name} has this exact version and is online.")
        } else {
            format!("{name} has this exact version. It is offline, last heard from {}.", ago(heard(p, now)))
        };
        return (Safety::Stored, detail);
    }
    let online: Vec<(&str, &Peer)> = known().filter(|(_, p)| p.online()).collect();
    if let Some((name, _)) = online.iter().find(|(_, p)| p.partial.contains(hash)) {
        return (Safety::Copying, format!("{name} has part of it so far."));
    }
    let names: Vec<&str> = boxes.iter().map(|b| b.name).collect();
    let detail = if boxes.is_empty() {
        "This pool has no storage device.".into()
    } else if online.is_empty() {
        format!("Offline: {}. It will copy the file when it is back.", list(&names))
    } else if !here {
        "No device that is online has a full copy to pass on.".into()
    } else if online.iter().all(|(_, p)| p.ann.free < size) {
        let names: Vec<&str> = online.iter().map(|(n, _)| *n).collect();
        format!("No room for it on: {}.", list(&names))
    } else {
        "Waiting for a storage device to copy it.".into()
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
            if pending.remove(&name).is_none() && st.backed_up(&file.hash) {
                result.backed_up += 1;
            }
        }
        result.files += pending.len();
        Ok(Some(result))
    }

    pub(super) async fn info(&self, path: &str) -> Result<Value> {
        ensure!(!storage::hidden(path), "names that start with a dot stay on this device and are not shared");
        // A snapshot hides files being edited.
        let snapshot = self.checkout();
        let unsaved = if snapshot.is_some() || !self.edits() { HashMap::new() } else { self.unsaved().await? };
        let path = &self.spelled(path);
        let path = &match respell(path, unsaved.keys().map(String::as_str)) {
            Some(p) if self.with_tree(|t| t.find(path).is_none()) => p.to_string(),
            _ => path.clone(),
        };

        let now = now_ms();
        let m = self.members.read().unwrap();
        let live = self.tree.read().unwrap();
        let tree = snapshot.as_deref().unwrap_or(&live);
        let st = self.state.read().unwrap();
        let others = || m.view.members.iter().filter(|(id, _)| **id != self.ep.id() && **id != self.pool);
        let boxes: Vec<StorageBox> = others()
            .filter(|(_, d)| d.role == Role::Storage)
            .map(|(id, d)| StorageBox { name: &d.device.name, peer: st.peers.get(id) })
            .collect();
        let mine = |h: &Hash| st.blobs.get(h).is_some_and(|b| b.complete);
        let check = |f: &FileBody| {
            let here = mine(&f.hash) || st.peers.values().any(|p| p.online() && p.complete.contains(&f.hash));
            judge(&st, &f.hash, crypto::sealed_size(f.size), &boxes, here, now)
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
                1 if stored == 1 => "The 1 file here is on a storage device".into(),
                1 => "The 1 file here is not on a storage device yet".into(),
                _ if stored == total => format!("All {total} files are on a storage device"),
                _ => format!("{stored} of {total} files are on a storage device"),
            };
            let private = if snapshot.is_some() { 0 } else { storage::count_private(&self.set.work.join(path), false) };
            let private = match private {
                0 => String::new(),
                1 => "1 more file has a name that starts with a dot, and is only on this device. ".into(),
                n => format!("{n} more files have names that start with a dot, and are only on this device. "),
            };
            let detail = match (boxes.is_empty(), stored == total) {
                (true, _) => "This pool has no storage device.",
                (_, true) => "",
                _ => "Not there yet:",
            };
            let detail = format!("{private}{detail}").trim_end().to_string();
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
            let role = m.role.map(|r| r.to_string());
            devices.push(json!({ "name": self.device, "role": role, "this": true, "online": true,
                                 "holds": holds(mine(&f.hash), st.blobs.contains_key(&f.hash)) }));
            let mut rest: Vec<_> = others().map(|(id, d)| (d, st.peers.get(id))).collect();
            rest.sort_by_key(|(d, _)| (d.role != Role::Storage, d.device.name.clone()));
            devices.extend(rest.into_iter().map(|(d, p)| {
                let full = p.is_some_and(|p| p.complete.contains(&f.hash));
                let part = p.is_some_and(|p| p.partial.contains(&f.hash));
                json!({ "name": d.device.name, "role": d.role.to_string(), "this": false, "holds": holds(full, part),
                        "online": p.is_some_and(Peer::online), "heard": p.map(|p| heard(p, now)) })
            }));
        }
        // A conflict copy has no record of its own.
        let record = tree.conflicts.get(path).map_or(path.as_str(), |(record, _)| record);
        let versions = control::versions(&st.index, record, &m.view, now);
        let size = local.copied().or(shown.map(|(f, _)| f.size));
        Ok(json!({
            "path": path, "folder": false, "size": size, "modified": shown.map(|(_, t)| t),
            "state": safety.name(), "summary": safety.summary(), "detail": detail,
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
        ann.free = free;
        Peer {
            signed: Signed::new(&ann, &key, &key.public()),
            ann,
            complete: complete.iter().copied().collect(),
            partial: partial.iter().copied().collect(),
            wanted: HashMap::new(),
            last_seen: online.then(Instant::now),
        }
    }

    #[test]
    fn says_whether_a_storage_device_has_it() {
        let (h, old, now) = (Hash::new("new"), Hash::new("old"), 100 * DAY);
        let ask = |p: Option<&Peer>, here| {
            let (safety, detail) = judge(&State::default(), &h, 50, &[StorageBox { name: "box", peer: p }], here, now);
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
        assert!(judge(&State::default(), &h, 50, &[], true, now).1.contains("no storage device"));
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
