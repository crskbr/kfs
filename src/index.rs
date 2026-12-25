//! The shared index. Every peer publishes a signed announcement pointing at its
//! own listings; the pool is the union of all of them. Because each listing has
//! exactly one writer, merging needs no coordination.
use std::collections::{BTreeMap, HashMap, HashSet};

use anyhow::{Result, ensure};
use iroh::{EndpointAddr, SecretKey, Signature};
use iroh_blobs::Hash;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    pub path: String,
    pub size: u64,
    /// Milliseconds since the epoch.
    pub mtime: u64,
    pub hash: Hash,
}

/// Which blobs a peer can serve.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Holds {
    pub complete: Vec<Hash>,
    pub partial: Vec<Hash>,
    pub tags: BTreeMap<String, Hash>,
    pub owners: BTreeMap<String, iroh::EndpointId>,
    pub deleted: Vec<crate::node::tags::Deletion>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Announcement {
    pub addr: EndpointAddr,
    pub name: String,
    /// Wall clock milliseconds; the newest one per peer wins.
    pub seq: u64,
    /// Blob containing a postcard `Vec<FileEntry>`.
    pub files: Hash,
    /// Blob containing a postcard `Holds`.
    pub holds: Hash,
    /// Bytes this peer still offers for replicas of other peers' files.
    pub free: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Signed {
    body: Vec<u8>,
    sig: Vec<u8>,
}

impl Signed {
    fn message(pool: &[u8; 32], body: &[u8]) -> Vec<u8> {
        [b"poolfs-announce-v1".as_slice(), pool, body].concat()
    }

    pub fn new(a: &Announcement, key: &SecretKey, pool: &[u8; 32]) -> Self {
        let body = postcard::to_stdvec(a).expect("announcement serializes");
        let sig = key.sign(&Self::message(pool, &body)).to_bytes().to_vec();
        Self { body, sig }
    }

    /// Returns the announcement only if its claimed author signed it for this pool.
    pub fn open(&self, pool: &[u8; 32]) -> Result<Announcement> {
        let a: Announcement = postcard::from_bytes(&self.body)?;
        let sig: [u8; 64] = self.sig.as_slice().try_into()?;
        ensure!(a.addr.addrs.len() <= 32 && a.name.len() <= 64, "oversized announcement");
        a.addr
            .id
            .verify(&Self::message(pool, &self.body), &Signature::from_bytes(&sig))
            .map_err(|_| anyhow::anyhow!("bad signature"))?;
        Ok(a)
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub enum GossipMsg {
    /// Sent by the author: proves it is online right now.
    Live(Signed),
    /// Relayed on behalf of a peer that may be offline.
    Stored(Signed),
}

#[derive(Debug, Clone)]
pub struct Peer {
    pub ann: Announcement,
    pub signed: Signed,
    pub files: Vec<FileEntry>,
    pub complete: HashSet<Hash>,
    pub partial: HashSet<Hash>,
    pub tags: BTreeMap<String, Hash>,
    pub owners: BTreeMap<String, iroh::EndpointId>,
    pub last_seen: Option<std::time::Instant>,
}

impl Peer {
    pub fn online(&self) -> bool {
        self.last_seen.is_some_and(|t| t.elapsed() < super::node::OFFLINE_AFTER)
    }
}

/// Paths arrive from strangers: accept only plain relative paths.
pub fn path_ok(p: &str) -> bool {
    p.len() <= 1024
        && !p.is_empty()
        && p.split('/').all(|c| {
            !c.is_empty()
                && c != "."
                && c != ".."
                && c.len() <= 255
                && !c.chars().any(char::is_control)
        })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub ino: u64,
    pub parent: u64,
    pub name: String,
    pub mtime: u64,
    pub kind: Kind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Dir(BTreeMap<String, u64>),
    File { hash: Hash, size: u64 },
}

pub const ROOT: u64 = 1;

/// The merged directory tree everybody sees.
#[derive(Debug, Clone)]
pub struct Tree {
    pub nodes: HashMap<u64, Node>,
}

pub(crate) fn ino(kind: &str, path: &str, hash: Option<&Hash>) -> u64 {
    let mut h = blake3::Hasher::new();
    h.update(kind.as_bytes());
    h.update(path.as_bytes());
    if let Some(x) = hash {
        h.update(x.as_bytes());
    }
    // Avoid the reserved low ids (0 is a special NFS cookie, 1 is the root).
    u64::from_le_bytes(h.finalize().as_bytes()[..8].try_into().unwrap()).max(16)
}

impl Tree {
    pub fn empty() -> Self {
        let root = Node {
            ino: ROOT,
            parent: ROOT,
            name: String::new(),
            mtime: 1,
            kind: Kind::Dir(BTreeMap::new()),
        };
        Self { nodes: HashMap::from([(ROOT, root)]) }
    }

    /// Merge entries into one tree. Identical files collapse into one. When
    /// contents differ the newest keeps the name and the others stay visible as
    /// `name (conflict 1a2b3c4d).ext`. The result only depends on the set of
    /// entries, so all peers agree on it.
    pub fn build<'a>(entries: impl IntoIterator<Item = &'a FileEntry>, prev: &Tree, now: u64) -> Self {
        let mut by_path: BTreeMap<&str, Vec<&FileEntry>> = BTreeMap::new();
        for e in entries {
            if path_ok(&e.path) {
                by_path.entry(&e.path).or_default().push(e);
            }
        }
        let mut dirs: HashSet<&str> = HashSet::new();
        for path in by_path.keys() {
            for (i, _) in path.match_indices('/') {
                dirs.insert(&path[..i]);
            }
        }
        let mut tree = Self::empty();
        // Plain names first so a conflict name can never displace a real file.
        let mut conflicts = Vec::new();
        for (path, mut versions) in by_path {
            versions.sort_by(|a, b| {
                b.mtime.cmp(&a.mtime).then_with(|| a.hash.as_bytes().cmp(b.hash.as_bytes()))
            });
            let mut seen = HashSet::new();
            versions.retain(|e| seen.insert(e.hash));
            let mut versions = versions.into_iter();
            if !dirs.contains(path) {
                tree.insert(path, versions.next().unwrap());
            }
            conflicts.extend(versions.map(|e| (path, e)));
        }
        for (path, e) in conflicts {
            let (dir, name) = path.rsplit_once('/').map_or(("", path), |(d, n)| (d, n));
            let (stem, ext) = match name.rsplit_once('.') {
                Some((s, x)) if !s.is_empty() => (s, format!(".{x}")),
                _ => (name, String::new()),
            };
            let hex = e.hash.to_hex();
            let name = format!("{stem} (conflict {}){ext}", &hex[..8]);
            let full = if dir.is_empty() { name } else { format!("{dir}/{name}") };
            if path_ok(&full) && !dirs.contains(full.as_str()) {
                tree.insert(&full, e);
            }
        }
        // A directory's mtime moves exactly when its children change: the NFS
        // client uses it to decide when to drop its cached listing.
        for (id, node) in tree.nodes.iter_mut() {
            if let Kind::Dir(children) = &node.kind {
                node.mtime = match prev.nodes.get(id) {
                    Some(Node { mtime, kind: Kind::Dir(old), .. }) if old == children => *mtime,
                    Some(p) => now.max(p.mtime + 1),
                    None => now,
                };
            }
        }
        tree
    }

    fn insert(&mut self, path: &str, e: &FileEntry) {
        let mut parent = ROOT;
        let mut parts = path.split('/').peekable();
        let mut walked = String::new();
        while let Some(part) = parts.next() {
            if !walked.is_empty() {
                walked.push('/');
            }
            walked.push_str(part);
            let last = parts.peek().is_none();
            let id = if last { ino("f", path, Some(&e.hash)) } else { ino("d", &walked, None) };
            let Some(Node { kind: Kind::Dir(children), .. }) = self.nodes.get_mut(&parent) else {
                return;
            };
            if last && children.contains_key(part) {
                return;
            }
            children.insert(part.to_string(), id);
            self.nodes.entry(id).or_insert_with(|| Node {
                ino: id,
                parent,
                name: part.to_string(),
                mtime: e.mtime,
                kind: if last {
                    Kind::File { hash: e.hash, size: e.size }
                } else {
                    Kind::Dir(BTreeMap::new())
                },
            });
            parent = id;
        }
    }

    pub fn file_count(&self) -> usize {
        self.nodes.values().filter(|n| matches!(n.kind, Kind::File { .. })).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(path: &str, mtime: u64, content: &str) -> FileEntry {
        FileEntry { path: path.into(), size: content.len() as u64, mtime, hash: Hash::new(content) }
    }

    fn paths(t: &Tree) -> Vec<String> {
        fn walk(t: &Tree, id: u64, pre: &str, out: &mut Vec<String>) {
            if let Kind::Dir(c) = &t.nodes[&id].kind {
                for (n, i) in c {
                    let p = format!("{pre}{n}");
                    match t.nodes[i].kind {
                        Kind::Dir(_) => walk(t, *i, &format!("{p}/"), out),
                        _ => out.push(p),
                    }
                }
            }
        }
        let mut v = vec![];
        walk(t, ROOT, "", &mut v);
        v
    }

    #[test]
    fn merges_dedups_and_keeps_conflicts() {
        let files = [e("a/x.txt", 1, "old"), e("a/x.txt", 2, "new"), e("a/x.txt", 3, "new"), e("b", 1, "b")];
        let t = Tree::build(&files, &Tree::empty(), 10);
        let old = format!("a/x (conflict {}).txt", &Hash::new("old").to_hex()[..8]);
        assert_eq!(paths(&t), vec![old, "a/x.txt".into(), "b".into()]);
        // Order of arrival is irrelevant.
        let t2 = Tree::build(files.iter().rev(), &Tree::empty(), 10);
        assert_eq!(t.nodes, t2.nodes);
    }

    #[test]
    fn file_vs_directory_loses_nothing() {
        let t = Tree::build(&[e("a", 9, "file"), e("a/b", 1, "child")], &Tree::empty(), 1);
        assert_eq!(paths(&t).len(), 2);
        assert!(paths(&t).contains(&"a/b".to_string()));
    }

    #[test]
    fn hostile_paths_are_dropped() {
        for p in ["", "/etc/x", "../x", "a/../b", "a//b", "a/", "x\0y", "."] {
            assert!(!path_ok(p), "{p:?}");
        }
        assert!(path_ok("ünï/côdé file.txt"));
    }

    #[test]
    fn dir_mtime_changes_only_with_children() {
        let one = [e("d/a", 1, "a")];
        let t1 = Tree::build(&one, &Tree::empty(), 100);
        let t2 = Tree::build(&one, &t1, 200);
        assert_eq!(t1.nodes[&ino("d", "d", None)].mtime, t2.nodes[&ino("d", "d", None)].mtime);
        let t3 = Tree::build(&[e("d/a", 1, "a"), e("d/b", 1, "b")], &t2, 200);
        assert_eq!(t3.nodes[&ino("d", "d", None)].mtime, 200);
    }

    #[test]
    fn forged_announcements_are_rejected() {
        let (alice, mallory) = (SecretKey::generate(), SecretKey::generate());
        let ann = Announcement {
            addr: EndpointAddr::new(alice.public()),
            name: "alice".into(),
            seq: 1,
            files: Hash::new("f"),
            holds: Hash::new("h"),
            free: 0,
        };
        assert!(Signed::new(&ann, &alice, &[1; 32]).open(&[1; 32]).is_ok());
        assert!(Signed::new(&ann, &mallory, &[1; 32]).open(&[1; 32]).is_err());
        assert!(Signed::new(&ann, &alice, &[1; 32]).open(&[2; 32]).is_err(), "replay in another pool");
    }
}
